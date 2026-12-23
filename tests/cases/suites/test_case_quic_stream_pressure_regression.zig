// Fresh and resumed connections fill the shared QUIC stream pool, deliver a transport close and recover.
const std = @import("std");
const wizdns = @import("wizdns");
const process = @import("../../support/core/process_runner.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const flow = @import("../support/quic_flow_peer.zig");
const q = wizdns.platform.bindings.quic;
const ssl = wizdns.platform.bindings.ssl;

fn snapshot(port: u16) !std.json.Parsed(std.json.Value) {
    var response = try fixtures.httpGet(port, "/stats", 5000, std.testing.allocator);
    defer response.deinit(std.testing.allocator);
    return std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{});
}

fn run(http3: bool, workers: usize, comptime force_poll: bool, resumption: bool) !void {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    const metrics_port = try process.pickEphemeralTcpPort();
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"quic","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":4,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["{s}"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["pressure.stream.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{ metrics_port, if (http3) "doh" else "doq", workers, if (http3) "h3" else "doq" });
    defer a.free(config);
    const spawn = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    var child = try spawn(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = try process.listenerPort(&tmp, "dns.log", "quic");
    const address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    const streams = try a.alloc(flow.Stream, 11);
    defer a.free(streams);
    @memset(streams, .{});
    var cache: runtime.tls_context.ClientSessionCache = .{};
    defer cache.deinit();
    var peers: [3]*flow.Peer = undefined;
    var initialized: usize = 0;
    defer for (peers[0..initialized]) |peer| peer.deinit();
    const fragment: []const u8 = if (http3) &flow.partial_headers else &.{0};
    const invalid_settings = [_]u8{ 4, 0 };
    var used: usize = 0;
    for (&peers, 0..) |*peer, index| {
        peer.* = try flow.Peer.init(address, if (http3) .h3 else .doq, false, if (resumption) &cache else null, null);
        initialized += 1;
        try std.testing.expectEqual(@as(c_int, if (resumption and index != 0) 1 else 0), ssl.SSL_session_reused(peer.*.ssl_handle));
        const count: usize = if (index == 2) 2 else 3;
        for (0..count) |_| {
            const stream = &streams[used];
            try peer.*.submitPartial(stream, fragment);
            const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
            while (stream.acknowledged_bytes != fragment.len) try peer.*.drive(deadline);
            used += 1;
        }
        if (resumption and index == 0) {
            const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
            while (true) {
                if (cache.acquire()) |cached| {
                    defer ssl.SSL_SESSION_free(cached);
                    try std.testing.expectEqual(1, ssl.SSL_SESSION_is_resumable(cached));
                    break;
                }
                try peer.*.drive(deadline);
            }
        }
    }
    try std.testing.expectEqual(8, used);
    var full = try snapshot(metrics_port);
    defer full.deinit();
    const listener = full.value.object.get("listeners").?.object.get("quic").?.object;
    const stats = listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(0, listener.get("requests").?.integer);
    try std.testing.expectEqual(0, listener.get("inflight").?.integer);
    try std.testing.expectEqual(8, stats.get("quic_stream_capacity").?.integer);
    try std.testing.expectEqual(8, stats.get("quic_stream_used").?.integer);
    try std.testing.expectEqual(0, stats.get("quic_stream_rejected").?.integer);
    try std.testing.expectEqual(3, stats.get("active_units").?.integer);
    const pressured_index: usize = if (resumption) 1 else 0;
    const pressured = peers[pressured_index];
    try pressured.submitPartial(&streams[8], fragment);
    const reject_deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (streams[8].closes == 0) try pressured.drive(reject_deadline);
    // Stream-level rejection keeps the multiplexed connection alive.
    var rejected_snap = try snapshot(metrics_port);
    defer rejected_snap.deinit();
    const rejected_stats = rejected_snap.value.object.get("listeners").?.object.get("quic").?.object.get("connections").?.object.get("runtime").?.object;
    try std.testing.expect(rejected_stats.get("quic_stream_rejected").?.integer >= 1);
    try std.testing.expectEqual(8, rejected_stats.get("quic_stream_used").?.integer);
    try std.testing.expectEqual(3, rejected_stats.get("active_units").?.integer);

    // Cancel one partial stream on the pressured connection to free a slot without closing the connection.
    const freed_stream = &streams[pressured_index * 3];
    try pressured.cancel(freed_stream);
    const release_deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (true) {
        try pressured.drive(release_deadline);
        var retired = try snapshot(metrics_port);
        defer retired.deinit();
        const retired_stats = retired.value.object.get("listeners").?.object.get("quic").?.object.get("connections").?.object.get("runtime").?.object;
        if (retired_stats.get("quic_stream_used").?.integer == 7) break;
        if (runtime.time.monotonicNs() >= release_deadline) return error.RetirementTimeout;
        runtime.time.sleepNs(5 * std.time.ns_per_ms);
    }
    const packet = try runtime.buildDnsQuery(a, 7, "pressure.stream.test", 1);
    defer a.free(packet);
    const framed = try a.alloc(u8, packet.len + 2);
    defer a.free(framed);
    std.mem.writeInt(u16, framed[0..2], @intCast(packet.len), .big);
    @memcpy(framed[2..], packet);
    const replacement = try flow.Peer.init(address, if (http3) .h3 else .doq, false, if (resumption) &cache else null, null);
    defer replacement.deinit();
    try std.testing.expectEqual(@as(c_int, if (resumption) 1 else 0), ssl.SSL_session_reused(replacement.ssl_handle));
    const request = if (http3) packet else framed;
    const answer = &streams[9];
    try replacement.submit(answer, request);
    const answer_deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (!answer.fin or answer.closes == 0) try replacement.drive(answer_deadline);
    const response = answer.bytes[(if (http3) @as(usize, 0) else 2)..answer.len];
    if (http3) {
        try std.testing.expectEqual(200, answer.status);
    } else {
        try std.testing.expectEqual(response.len, std.mem.readInt(u16, answer.bytes[0..2], .big));
    }
    const expected = try runtime.dns.response_validation.queryExpectation(packet);
    try std.testing.expectEqual(3, try runtime.dns.response_validation.validateResponseMatchesExpectation(response, expected));
    var recovered = try snapshot(metrics_port);
    defer recovered.deinit();
    const recovered_listener = recovered.value.object.get("listeners").?.object.get("quic").?.object;
    const recovered_stats = recovered_listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(1, recovered_listener.get("requests").?.integer);
    try std.testing.expectEqual(1, recovered_listener.get("responses").?.integer);
    try std.testing.expectEqual(0, recovered_listener.get("inflight").?.integer);
    try std.testing.expect(recovered_stats.get("quic_stream_rejected").?.integer >= 1);
    const retained = recovered_stats.get("quic_stream_used").?.integer;
    // Seven partial requests remain; the completed response may still be borrowed until its ACK.
    try std.testing.expect(retained >= 7 and retained <= 8);
    try std.testing.expectEqual(4, recovered_stats.get("active_units").?.integer);
    try std.testing.expectEqual(0, recovered_stats.get("admission_rejected_connections").?.integer);
    try std.testing.expectEqual(0, recovered_stats.get("admission_rejected_ingress_queue").?.integer);
    try std.testing.expectEqual(0, recovered_stats.get("admission_rejected_result_queue").?.integer);
    const upstream = recovered.value.object.get("upstreams").?.object.get("unused").?.object;
    try std.testing.expectEqual(0, upstream.get("queries").?.integer);
    try std.testing.expectEqual(0, upstream.get("inflight").?.integer);
    if (http3) {
        try replacement.submitPartial(&streams[10], &invalid_settings);
        try replacement.expectClose(q.c.NGTCP2_CCERR_TYPE_APPLICATION, wizdns.platform.bindings.http3.c.NGHTTP3_H3_FRAME_UNEXPECTED);
    }
    try process.stopGracefully(&child);
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
}

test "case: QUIC stream pressure delivers transport close and recovers" {
    for ([_]bool{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| try run(http3, workers, false, false);
}

test "case: poll QUIC stream pressure delivers transport close and recovers" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    for ([_]bool{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| try run(http3, workers, true, false);
}

test "case: resumed QUIC connections share stream pressure and recover" {
    for ([_]bool{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| try run(http3, workers, false, true);
}

test "case: poll resumed QUIC connections share stream pressure and recover" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    for ([_]bool{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| try run(http3, workers, true, true);
}
