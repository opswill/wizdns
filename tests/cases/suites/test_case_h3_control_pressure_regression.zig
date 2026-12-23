// Real H3 peers receive control/QPACK application closes with partial requests, then replacement queries succeed.
const std = @import("std");
const wizdns = @import("wizdns");
const process = @import("../../support/core/process_runner.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const flow = @import("../support/quic_flow_peer.zig");
const q = wizdns.platform.bindings.quic;
const h3 = wizdns.platform.bindings.http3;
const Attack = enum { control, encoder, decoder };

fn snapshot(port: u16) !std.json.Parsed(std.json.Value) {
    var response = try fixtures.httpGet(port, "/stats", 5000, std.testing.allocator);
    defer response.deinit(std.testing.allocator);
    return std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{});
}

fn run(workers: usize, comptime force_poll: bool, attack: Attack) !void {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    const metrics_port = try process.pickEphemeralTcpPort();
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"h3","protocol":"doh","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":4,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h3"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["control.close.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{ metrics_port, workers });
    defer a.free(config);
    const spawn = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    var child = try spawn(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = try process.listenerPort(&tmp, "dns.log", "h3");
    const address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    const streams = try a.alloc(flow.Stream, 5);
    defer a.free(streams);
    @memset(streams, .{});
    const settings = [_]u8{ 0, 4, 0 };
    var defaults: h3.ConnectionSettings = undefined;
    h3.settings_default(&defaults);
    const limit: usize = switch (attack) {
        .control => @intCast(2 * defaults.glitch_ratelim_burst),
        .encoder => 128 * 1024,
        .decoder => 4 * 1024,
    };
    const payload = try a.alloc(u8, if (attack == .control) settings.len + 2 * limit else limit + 2);
    defer a.free(payload);
    const peer = try flow.Peer.init(address, .raw_h3, false, null, null);
    defer peer.deinit();
    try peer.submitControl(&streams[0], &settings);
    for (streams[1..3]) |*stream| {
        try peer.submitPartial(stream, &flow.partial_headers);
        const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (stream.acknowledged_bytes != flow.partial_headers.len) try peer.drive(deadline);
    }
    var held = try snapshot(metrics_port);
    defer held.deinit();
    const held_listener = held.value.object.get("listeners").?.object.get("h3").?.object;
    try std.testing.expectEqual(0, held_listener.get("requests").?.integer);
    try std.testing.expectEqual(0, held_listener.get("inflight").?.integer);
    const held_stats = held_listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(2, held_stats.get("quic_stream_used").?.integer);
    try std.testing.expectEqual(1, held_stats.get("active_units").?.integer);
    const stream = if (attack == .control) &streams[0] else &streams[3];
    const code: u64 = switch (attack) {
        .control => h3.c.NGHTTP3_H3_EXCESSIVE_LOAD,
        .encoder => h3.c.NGHTTP3_QPACK_ENCODER_STREAM_ERROR,
        .decoder => h3.c.NGHTTP3_QPACK_DECODER_STREAM_ERROR,
    };
    if (attack == .control) {
        @memcpy(payload[0..settings.len], &settings);
        for (0..limit) |i| @memcpy(payload[settings.len + 2 * i ..][0..2], &[_]u8{ 0x21, 0 });
    } else {
        payload[0] = if (attack == .encoder) 2 else 3;
        @memset(payload[1..], if (attack == .encoder) @as(u8, 0x20) else 0x40);
        // nghttp3 >= 1.20 bounds repeated decoder cancellations; finish with an invalid 0-increment instruction.
        if (attack == .decoder) payload[payload.len - 1] = 0x00;
        try peer.submitControl(stream, payload[0 .. payload.len - 1]);
        const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (stream.acknowledged_bytes != payload.len - 1) try peer.drive(deadline);
    }
    peer.writePartial(stream, payload) catch |err| try std.testing.expectEqual(error.QuicReadFailed, err);
    try peer.expectClose(q.c.NGTCP2_CCERR_TYPE_APPLICATION, code);
    const replacement = try flow.Peer.init(address, .h3, false, null, null);
    defer replacement.deinit();
    const packet = try runtime.buildDnsQuery(a, 1, "control.close.test", 1);
    defer a.free(packet);
    const answer = &streams[4];
    try replacement.submit(answer, packet);
    const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (!answer.fin or answer.closes == 0) try replacement.drive(deadline);
    try std.testing.expectEqual(200, answer.status);
    const validation = runtime.dns.response_validation;
    try std.testing.expectEqual(3, try validation.validateResponseMatchesExpectation(answer.bytes[0..answer.len], try validation.queryExpectation(packet)));
    var parsed = try snapshot(metrics_port);
    defer parsed.deinit();
    const listener = parsed.value.object.get("listeners").?.object.get("h3").?.object;
    try std.testing.expectEqual(1, listener.get("requests").?.integer);
    try std.testing.expectEqual(1, listener.get("responses").?.integer);
    try std.testing.expectEqual(0, listener.get("inflight").?.integer);
    const stats = listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(1, stats.get("active_units").?.integer);
    try std.testing.expect(stats.get("quic_stream_used").?.integer <= 1);
    for ([_][]const u8{ "admission_rejected_connections", "admission_rejected_ingress_queue", "admission_rejected_result_queue", "quic_stream_rejected" }) |key| try std.testing.expectEqual(0, stats.get(key).?.integer);
    const upstream = parsed.value.object.get("upstreams").?.object.get("unused").?.object;
    try std.testing.expectEqual(0, upstream.get("queries").?.integer);
    try std.testing.expectEqual(0, upstream.get("inflight").?.integer);
    try process.stopGracefully(&child);
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
}

test "case: H3 control pressure delivers application close and recovers" {
    for ([_]usize{ 1, 2, 4 }) |workers| for ([_]Attack{ .control, .encoder, .decoder }) |attack| try run(workers, false, attack);
}

test "case: poll H3 control pressure delivers application close and recovers" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    for ([_]usize{ 1, 2, 4 }) |workers| for ([_]Attack{ .control, .encoder, .decoder }) |attack| try run(workers, true, attack);
}
