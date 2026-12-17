// Real QUIC responses retransmit with withheld ACKs while seven partial streams fill the shared pool.
const std = @import("std");
const wizdns = @import("wizdns");
const process = @import("../../support/core/process_runner.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const answers = @import("../../support/asserts/dns_packet_asserts.zig");
const flow = @import("../support/quic_flow_peer.zig");
const q = wizdns.platform.bindings.quic;
const Phase = enum { release, cancel, stop };

fn snapshot(port: u16) !std.json.Parsed(std.json.Value) {
    var response = try fixtures.httpGet(port, "/stats", 5000, std.testing.allocator);
    defer response.deinit(std.testing.allocator);
    return std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{});
}

fn run(http3: bool, workers: usize, comptime force_poll: bool, phase: Phase) !void {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    const txt: [255]u8 = @splat('x');
    const entry = try a.print("{{\"name\":\"ack.retention.test\",\"type\":\"TXT\",\"data\":\"{s}\",\"ttl\":60}}", .{txt});
    defer a.free(entry);
    const entries: [160][]const u8 = @splat(entry);
    const records = try std.mem.join(a, ",", &entries);
    defer a.free(records);
    const metrics_port = try process.pickEphemeralTcpPort();
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"quic","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":4,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["{s}"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["ack.retention.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR","answer":[{s}]}}}}]}}]}},
        \\{{"name":"health","request":[{{"match":{{"qname":{{"full":["health.ack.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{ metrics_port, if (http3) "doh" else "doq", workers, if (http3) "h3" else "doq", records });
    defer a.free(config);
    const spawn = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    var child = try spawn(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = try process.listenerPort(&tmp, "dns.log", "quic");
    const address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    const packet = try runtime.buildDnsQuery(a, 1, "ack.retention.test", 16);
    defer a.free(packet);
    const health = try runtime.buildDnsQuery(a, 2, "health.ack.test", 1);
    defer a.free(health);
    const framed = try a.alloc(u8, packet.len + 2);
    defer a.free(framed);
    std.mem.writeInt(u16, framed[0..2], @intCast(packet.len), .big);
    @memcpy(framed[2..], packet);
    const health_framed = try a.alloc(u8, health.len + 2);
    defer a.free(health_framed);
    std.mem.writeInt(u16, health_framed[0..2], @intCast(health.len), .big);
    @memcpy(health_framed[2..], health);
    const streams = try a.alloc(flow.Stream, 9);
    defer a.free(streams);
    @memset(streams, .{});
    var trace: flow.Trace = .{};
    var peers: [3]*flow.Peer = undefined;
    var initialized: usize = 0;
    defer for (peers[0..initialized]) |peer| peer.deinit();
    var used: usize = 0;
    const fragment: []const u8 = if (http3) &flow.partial_headers else &.{0};
    for (&peers, 0..) |*peer, i| {
        peer.* = try flow.Peer.init(address, if (http3) .h3 else .doq, i == 0, null, if (i == 0) &trace else null);
        initialized += 1;
        for (0..@as(usize, if (i == 1) 3 else 2)) |_| {
            try peer.*.submitPartial(&streams[used], fragment);
            const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
            while (streams[used].acknowledged_bytes != fragment.len) try peer.*.drive(deadline);
            used += 1;
        }
    }
    try std.testing.expectEqual(7, used);
    const peer = peers[0];
    const answer = &streams[7];
    try std.testing.expectEqual(0, q.conn_open_bidi_stream(peer.conn.?, &answer.stream_id, answer));
    trace.stream_id = answer.stream_id;
    try peer.submitOpened(answer, if (http3) packet else framed);
    const credits = q.c.ngtcp2_conn_get_streams_bidi_left2(peer.conn.?);
    const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (trace.repeated_frames == 0) try peer.receiveOnly(deadline);
    try std.testing.expect(trace.first_packet != trace.last_packet);
    try std.testing.expectEqual(8, answer.wire_len);
    try std.testing.expect(!answer.fin and answer.closes == 0);
    var held = try snapshot(metrics_port);
    defer held.deinit();
    const listener = held.value.object.get("listeners").?.object.get("quic").?.object;
    const stats = listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(1, listener.get("requests").?.integer);
    try std.testing.expectEqual(1, listener.get("responses").?.integer);
    try std.testing.expectEqual(0, listener.get("inflight").?.integer);
    try std.testing.expectEqual(8, stats.get("quic_stream_used").?.integer);
    try std.testing.expectEqual(3, stats.get("active_units").?.integer);
    for ([_][]const u8{ "admission_rejected_connections", "admission_rejected_ingress_queue", "admission_rejected_result_queue", "quic_stream_rejected" }) |key| try std.testing.expectEqual(0, stats.get(key).?.integer);
    if (phase != .stop) {
        if (phase == .cancel) try peer.cancel(answer) else try peer.release(answer);
        const complete_by = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (q.c.ngtcp2_conn_get_streams_bidi_left2(peer.conn.?) <= credits) try peer.drive(complete_by);
        try std.testing.expectEqual(1, answer.closes);
        if (phase == .release) {
            try std.testing.expect(answer.fin);
            const offset: usize = if (http3) 0 else 2;
            if (http3) try std.testing.expectEqual(200, answer.status) else try std.testing.expectEqual(answer.len - 2, std.mem.readInt(u16, answer.bytes[0..2], .big));
            try answers.expectTxtAnswers(answer.bytes[offset..answer.len], packet, 160, 60, &txt);
        }
        var drained = try snapshot(metrics_port);
        defer drained.deinit();
        const live = drained.value.object.get("listeners").?.object.get("quic").?.object;
        try std.testing.expectEqual(7, live.get("connections").?.object.get("runtime").?.object.get("quic_stream_used").?.integer);
        const next = &streams[8];
        try peer.submit(next, if (http3) health else health_framed);
        try peer.release(next);
        const healthy_by = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (!next.fin or next.closes == 0) try peer.drive(healthy_by);
        const offset: usize = if (http3) 0 else 2;
        if (http3) try std.testing.expectEqual(200, next.status) else try std.testing.expectEqual(next.len - 2, std.mem.readInt(u16, next.bytes[0..2], .big));
        const validation = runtime.dns.response_validation;
        try std.testing.expectEqual(3, try validation.validateResponseMatchesExpectation(next.bytes[offset..next.len], try validation.queryExpectation(health)));
    }
    var final = try snapshot(metrics_port);
    defer final.deinit();
    const final_listener = final.value.object.get("listeners").?.object.get("quic").?.object;
    const completed: i64 = if (phase == .stop) 1 else 2;
    try std.testing.expectEqual(completed, final_listener.get("requests").?.integer);
    try std.testing.expectEqual(completed, final_listener.get("responses").?.integer);
    try std.testing.expectEqual(0, final_listener.get("inflight").?.integer);
    const final_stats = final_listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(3, final_stats.get("active_units").?.integer);
    const retained = final_stats.get("quic_stream_used").?.integer;
    if (phase == .stop) try std.testing.expectEqual(8, retained) else try std.testing.expect(retained >= 7 and retained <= 8);
    for ([_][]const u8{ "admission_rejected_connections", "admission_rejected_ingress_queue", "admission_rejected_result_queue", "quic_stream_rejected" }) |key| try std.testing.expectEqual(0, final_stats.get(key).?.integer);
    const upstream = final.value.object.get("upstreams").?.object.get("unused").?.object;
    try std.testing.expectEqual(0, upstream.get("queries").?.integer);
    try std.testing.expectEqual(0, upstream.get("inflight").?.integer);
    try process.stopGracefully(&child);
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
}

test "case: QUIC ACK retention retransmits releases cancels and stops with shared storage full" {
    for ([_]bool{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| for ([_]Phase{ .release, .cancel, .stop }) |phase| try run(http3, workers, false, phase);
}

test "case: poll QUIC ACK retention retransmits releases cancels and stops with shared storage full" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    for ([_]bool{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| for ([_]Phase{ .release, .cancel, .stop }) |phase| try run(http3, workers, true, phase);
}
