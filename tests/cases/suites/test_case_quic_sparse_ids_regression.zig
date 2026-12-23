// Real DoQ/H3 sparse ID history is shared, survives request close, and contracts when gaps fill.
const std = @import("std");
const wizdns = @import("wizdns");
const process = @import("../../support/core/process_runner.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const flow = @import("../support/quic_flow_peer.zig");
const q = wizdns.platform.bindings.quic;

fn expectRanges(port: u16, expected: i64) !void {
    const a = std.testing.allocator;
    var response = try fixtures.httpGet(port, "/stats", 5000, a);
    defer response.deinit(a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, response.body, .{});
    defer parsed.deinit();
    const stats = parsed.value.object.get("listeners").?.object.get("quic").?.object.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(16, stats.get("quic_id_range_capacity").?.integer);
    try std.testing.expectEqual(expected, stats.get("quic_id_range_used").?.integer);
    try std.testing.expectEqual(0, stats.get("quic_id_range_rejected").?.integer);
    try std.testing.expectEqual(0, stats.get("inflight_jobs").?.integer);
}

fn finish(peer: *flow.Peer, stream: *flow.Stream) !void {
    const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (!stream.fin or stream.closes == 0) try peer.drive(deadline);
    try std.testing.expectEqual(1, stream.closes);
    const http3 = peer.http != null;
    try std.testing.expect(stream.len >= (if (http3) @as(usize, 12) else 14));
    const packet = stream.bytes[(if (http3) @as(usize, 0) else 2)..stream.len];
    if (http3) {
        try std.testing.expectEqual(200, stream.status);
    } else {
        try std.testing.expectEqual(packet.len, std.mem.readInt(u16, stream.bytes[0..2], .big));
    }
    try std.testing.expectEqual(7, std.mem.readInt(u16, packet[0..2], .big));
    try std.testing.expectEqual(3, packet[3] & 0xf);
}

fn run(http3: bool, workers: usize) !void {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    const metrics_port = try process.pickEphemeralTcpPort();
    const cfg = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"quic","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":8,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["{s}"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["sparse.ids.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{ metrics_port, if (http3) "doh" else "doq", workers, if (http3) "h3" else "doq" });
    defer a.free(cfg);
    var child = try process.spawnWithConfig(&tmp, "config.json", cfg);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = try process.listenerPort(&tmp, "dns.log", "quic");
    const query = try runtime.buildDnsQuery(a, 7, "sparse.ids.test", 1);
    defer a.free(query);
    const framed = try a.alloc(u8, query.len + 2);
    defer a.free(framed);
    std.mem.writeInt(u16, framed[0..2], @intCast(query.len), .big);
    @memcpy(framed[2..], query);
    const request = if (http3) query else framed;
    var peers: [3]*flow.Peer = undefined;
    var initialized: usize = 0;
    defer for (peers[0..initialized]) |peer| peer.deinit();
    const streams = try a.alloc(flow.Stream, 36);
    defer a.free(streams);
    @memset(streams, .{});
    var expected: i64 = 0;
    for (&peers, 0..) |*peer, owner| {
        peer.* = try flow.Peer.init(runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port), if (http3) .h3 else .doq, false, null, null);
        initialized += 1;
        const count: usize = if (owner == 2) 4 else 6;
        for (0..count) |i| {
            const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
            while (q.c.ngtcp2_conn_get_streams_bidi_left2(peer.*.conn.?) < 2) try peer.*.drive(deadline);
            const gap = &streams[owner * 12 + i * 2];
            try std.testing.expectEqual(0, q.conn_open_bidi_stream(peer.*.conn.?, &gap.stream_id, gap));
            const stream = &streams[owner * 12 + i * 2 + 1];
            try peer.*.submit(stream, request);
            try finish(peer.*, stream);
            expected += 1;
            try expectRanges(metrics_port, expected);
        }
    }
    for (peers, 0..) |peer, owner| {
        const count: usize = if (owner == 2) 4 else 6;
        for (0..count) |i| {
            const stream = &streams[owner * 12 + i * 2];
            try peer.submitOpened(stream, request);
            try finish(peer, stream);
            expected -= 1;
            try expectRanges(metrics_port, expected);
        }
    }
    try process.stopGracefully(&child);
}

test "case: DoQ sparse stream IDs retain bounded history across owners and recover when gaps fill" {
    try run(false, 1);
    try run(false, 4);
}

test "case: H3 sparse stream IDs retain bounded history across owners and recover when gaps fill" {
    try run(true, 1);
    try run(true, 4);
}
