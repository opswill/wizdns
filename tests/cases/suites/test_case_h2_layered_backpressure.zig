// Real H2 flow-window recovery transitions into TLS backpressure with cancellation and stop.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const h2 = @import("wizdns").platform.bindings.http2;
const runtime = @import("../support/dns_client_runtime.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const answers_assert = @import("../../support/asserts/dns_packet_asserts.zig");
const Connection = @import("../support/tls_connection.zig").Connection;
const flow = @import("../support/h2_flow_client.zig");
const streams = 128;
const Observed = flow.Observations(streams);

fn run(force_poll: bool) !void {
    try process_trace.requireSupported();
    const allocator = std.testing.allocator;
    const entry = try allocator.print("{{\"name\":\"payload.owner.test\",\"type\":\"TXT\",\"data\":\"{s}\",\"ttl\":60}}", .{@as([255]u8, @splat('x'))});
    defer allocator.free(entry);
    const entries: [160][]const u8 = @splat(entry);
    const answers = try std.mem.join(allocator, ",", &entries);
    defer allocator.free(answers);
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);
    var port: u16 = 0;
    const cfg = try allocator.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
        \\"listeners":[{{"name":"doh","protocol":"doh","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"payload","request":[{{"match":{{"qname":{{"full":["payload.owner.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR","answer":[{s}]}}}}]}}]}},
        \\{{"name":"health","request":[{{"match":{{"qname":{{"full":["health.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{ port, answers });
    defer allocator.free(cfg);
    var child = try process.spawnWithConfigObservedSend(&tmp, "config.json", cfg, force_poll);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    port = try process.listenerPort(&tmp, "dns.log", "doh");
    for (0..3) |phase| {
        var conn = try Connection.initWithReceiveBuffer(port, "h2", 16384);
        defer conn.deinit();
        const observed = try allocator.create(Observed);
        observed.* = .{};
        defer allocator.destroy(observed);
        var callbacks: ?*h2.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
        defer h2.nghttp2_session_callbacks_del(callbacks);
        h2.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, Observed.frame);
        h2.nghttp2_session_callbacks_set_on_header_callback(callbacks, Observed.header);
        h2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, Observed.data);
        h2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, Observed.close);
        var session: ?*h2.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&session, callbacks, observed, null));
        defer h2.nghttp2_session_del(session);
        try flow.window(session, 0);
        // Grant ample connection credit so only the stream window gates the initial responses.
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_set_local_window_size(session, 0, 0, 16 * 1024 * 1024));
        for (0..streams) |i| try flow.request(&conn, session, @intCast(1000 + i), @intCast(1 + 2 * i), "payload.owner.test", 16);
        var deadline = runtime.net.makeDeadlineNs(5000).?;
        while (std.mem.findScalar(bool, &observed.headers, false) != null) try flow.read(&conn, session, deadline);
        for (observed.lengths) |length| try std.testing.expectEqual(@as(usize, 0), length);
        for (observed.closes) |count| try std.testing.expectEqual(@as(usize, 0), count);
        try clients.queryDnsOverDohH2ExpectRcode(port, "health.owner.test", 3, 200);
        const start = try process_trace.traceSize(&tmp, "config.json.send.trace");
        try flow.window(session, 65535);
        try flow.flush(&conn, session);
        try process_trace.waitBlocked(&tmp, "config.json.send.trace", start, port);
        try clients.queryDnsOverDohH2ExpectRcode(port, "health.owner.test", 3, 201);
        if (phase == 2) {
            try process.stopGracefully(&child);
            continue;
        }
        if (phase == 1) {
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_rst_stream(session, 0, streams * 2 - 1, 8));
            try flow.flush(&conn, session);
        }
        try runtime.socket.setRecvBufferBytes(conn.session.socket_fd, 1024 * 1024);
        deadline = runtime.net.makeDeadlineNs(30000).?;
        while (std.mem.findScalar(usize, &observed.closes, 0) != null) try flow.read(&conn, session, deadline);
        for (0..streams) |i| {
            try std.testing.expectEqual(@as(usize, 1), observed.closes[i]);
            if (phase == 1 and i == streams - 1) {
                try std.testing.expectEqual(@as(u32, 8), observed.codes[i]);
                try std.testing.expectEqual(@as(usize, 0), observed.lengths[i]);
                continue;
            }
            try std.testing.expectEqual(@as(u32, 0), observed.codes[i]);
            const body = observed.bodies[i][0..observed.lengths[i]];
            try std.testing.expectEqual(@as(u16, 200), observed.statuses[i]);
            const query = try runtime.buildDnsQuery(allocator, @intCast(1000 + i), "payload.owner.test", 16);
            defer allocator.free(query);
            try answers_assert.expectTxtAnswers(body, query, 160, 60, &@as([255]u8, @splat('x')));
        }
        try clients.queryDnsOverDohH2ExpectRcode(port, "health.owner.test", 3, 202);
    }
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
}

test "case: H2 flow-to-TLS backpressure resumes cancels and stops" {
    try run(false);
}

test "case: poll H2 flow-to-TLS backpressure resumes cancels and stops" {
    try run(true);
}
