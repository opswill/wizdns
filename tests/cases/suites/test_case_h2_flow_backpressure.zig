// Real listener flow control: blocked streams, sibling cancellation, reuse and bounded shutdown.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const wizdns = @import("wizdns");
const h2 = wizdns.platform.bindings.http2;
const runtime = @import("../support/dns_client_runtime.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const answers_assert = @import("../../support/asserts/dns_packet_asserts.zig");
const Connection = @import("../support/tls_connection.zig").Connection;

const h2_client = @import("../support/h2_flow_client.zig");
const Observed = h2_client.Observations(3);
const request = h2_client.request;
const read = h2_client.read;
const flush = h2_client.flush;
const window = h2_client.window;

fn run(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    for ([_]bool{ false, true }) |cancel_first| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        var port: u16 = 0;
        const cfg = try std.testing.allocator.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
            \\"listeners":[{{"name":"doh","protocol":"doh","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2"]}}}}],
            \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
            \\"rules":[{{"name":"health","request":[{{"match":{{"qname":{{"full":["health.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{port});
        defer std.testing.allocator.free(cfg);
        var child = try spawn(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        port = try process.listenerPort(&tmp, "dns.log", "doh");
        var conn = try Connection.init(port, "h2");
        defer conn.deinit();
        var observed: Observed = .{};
        var callbacks: ?*h2.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
        defer h2.nghttp2_session_callbacks_del(callbacks);
        h2.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, Observed.frame);
        h2.nghttp2_session_callbacks_set_on_header_callback(callbacks, Observed.header);
        h2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, Observed.data);
        h2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, Observed.close);
        var session: ?*h2.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&session, callbacks, &observed, null));
        defer h2.nghttp2_session_del(session);
        try window(session, 0);
        try request(&conn, session, 101, 1, "health.owner.test", 1);
        try request(&conn, session, 102, 3, "health.owner.test", 1);
        var deadline = runtime.net.makeDeadlineNs(3000).?;
        while (!observed.headers[0] or !observed.headers[1]) try read(&conn, session, deadline);
        try std.testing.expectEqual([3]usize{ 0, 0, 0 }, observed.lengths);
        try std.testing.expectEqual([3]usize{ 0, 0, 0 }, observed.closes);
        try clients.queryDnsOverDohH2ExpectRcode(port, "health.owner.test", 3, 200);
        if (cancel_first) try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_rst_stream(session, 0, 1, 8));
        try window(session, 65535);
        try flush(&conn, session);
        deadline = runtime.net.makeDeadlineNs(3000).?;
        while (observed.closes[0] == 0 or observed.closes[1] == 0) try read(&conn, session, deadline);
        for (0..2) |i| {
            try std.testing.expectEqual(@as(usize, 1), observed.closes[i]);
            if (i == 0 and cancel_first) {
                try std.testing.expectEqual(@as(u32, 8), observed.codes[i]);
                try std.testing.expectEqual(@as(usize, 0), observed.lengths[i]);
                continue;
            }
            try std.testing.expectEqual(@as(u32, 0), observed.codes[i]);
            try std.testing.expectEqual(@as(u16, 200), observed.statuses[i]);
            const header = try runtime.dns.parseHeader(observed.bodies[i][0..observed.lengths[i]]);
            try std.testing.expectEqual(@as(u16, @intCast(101 + i)), header.id);
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
            try std.testing.expectEqual(@as(u1, 1), header.qr);
            const query = try runtime.buildDnsQuery(std.testing.allocator, @intCast(101 + i), "health.owner.test", 1);
            defer std.testing.allocator.free(query);
            try runtime.dns.response_validation.validateResponseMatchesQuery(observed.bodies[i][0..observed.lengths[i]], query);
            try std.testing.expectEqual(query.len, observed.lengths[i]);
            try std.testing.expectEqualSlices(u8, query[12..], observed.bodies[i][12..observed.lengths[i]]);
        }
        // Reuse the same connection, then stop while another response is flow-blocked.
        try window(session, 0);
        try request(&conn, session, 103, 5, "health.owner.test", 1);
        deadline = runtime.net.makeDeadlineNs(3000).?;
        while (!observed.headers[2]) try read(&conn, session, deadline);
        try std.testing.expectEqual(@as(usize, 0), observed.lengths[2]);
        try std.testing.expectEqual(@as(usize, 0), observed.closes[2]);
        try clients.queryDnsOverDohH2ExpectRcode(port, "health.owner.test", 3, 201);
        try process.stopGracefully(&child);
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    }
}
test "case: H2 real flow-blocked streams resume cancel reuse and stop" {
    try run(false);
}
test "case: poll H2 real flow-blocked streams resume cancel reuse and stop" {
    try process_trace.requireSupported();
    try run(true);
}

fn runConnectionWindow(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    const allocator = std.testing.allocator;
    const entry = try allocator.print("{{\"name\":\"payload.owner.test\",\"type\":\"TXT\",\"data\":\"{s}\",\"ttl\":60}}", .{@as([255]u8, @splat('x'))});
    defer allocator.free(entry);
    const entries: [160][]const u8 = @splat(entry);
    const answers = try std.mem.join(allocator, ",", &entries);
    defer allocator.free(answers);
    for ([_]bool{ false, true }) |cancel_blocked| {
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
        var child = try spawn(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        port = try process.listenerPort(&tmp, "dns.log", "doh");
        var conn = try Connection.init(port, "h2");
        defer conn.deinit();
        var observed: Observed = .{};
        var callbacks: ?*h2.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
        defer h2.nghttp2_session_callbacks_del(callbacks);
        h2.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, Observed.frame);
        h2.nghttp2_session_callbacks_set_on_header_callback(callbacks, Observed.header);
        h2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, Observed.data);
        h2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, Observed.close);
        var options: ?*h2.nghttp2_option = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_option_new(&options));
        defer h2.nghttp2_option_del(options);
        h2.nghttp2_option_set_no_auto_window_update(options, 1);
        var session: ?*h2.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&session, callbacks, &observed, options));
        defer h2.nghttp2_session_del(session);
        try window(session, 65535);
        // Finish one response first so the remaining connection credit is known exactly.
        try request(&conn, session, 101, 1, "payload.owner.test", 16);
        var deadline = runtime.net.makeDeadlineNs(3000).?;
        while (observed.closes[0] == 0) try read(&conn, session, deadline);
        try std.testing.expect(observed.lengths[0] > 32768 and observed.lengths[0] < 65535);
        try std.testing.expectEqual(@as(u32, 0), observed.codes[0]);
        const first = try runtime.dns.parseHeader(observed.bodies[0][0..observed.lengths[0]]);
        try std.testing.expectEqual(@as(u16, 160), first.ancount);
        try std.testing.expectEqual(@as(u4, 0), first.rcode);
        const first_query = try runtime.buildDnsQuery(allocator, 101, "payload.owner.test", 16);
        defer allocator.free(first_query);
        try std.testing.expectEqual(@as(u16, 200), observed.statuses[0]);
        try answers_assert.expectTxtAnswers(observed.bodies[0][0..observed.lengths[0]], first_query, 160, 60, &@as([255]u8, @splat('x')));
        try request(&conn, session, 102, 3, "payload.owner.test", 16);
        deadline = runtime.net.makeDeadlineNs(3000).?;
        while (observed.lengths[0] + observed.lengths[1] < 65535) try read(&conn, session, deadline);
        try std.testing.expectEqual(@as(usize, 65535), observed.lengths[0] + observed.lengths[1]);
        try std.testing.expect(observed.headers[1]);
        try std.testing.expectEqual(@as(usize, 0), observed.closes[1]);
        try clients.queryDnsOverDohH2ExpectRcode(port, "health.owner.test", 3, 210);
        if (cancel_blocked) {
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_rst_stream(session, 0, 3, 8));
            try request(&conn, session, 103, 5, "payload.owner.test", 16);
            deadline = runtime.net.makeDeadlineNs(3000).?;
            while (!observed.headers[2]) try read(&conn, session, deadline);
            try std.testing.expectEqual(@as(usize, 0), observed.lengths[2]);
        }
        const partial_len = observed.lengths[1];
        // Only connection credit is returned; each stream still has sufficient independent credit.
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_consume_connection(session, 65535));
        try flush(&conn, session);
        const resumed: usize = if (cancel_blocked) 2 else 1;
        deadline = runtime.net.makeDeadlineNs(3000).?;
        while (observed.closes[resumed] == 0) try read(&conn, session, deadline);
        try std.testing.expectEqual(@as(usize, 1), observed.closes[resumed]);
        try std.testing.expectEqual(@as(u32, 0), observed.codes[resumed]);
        try std.testing.expectEqual(observed.lengths[0], observed.lengths[resumed]);
        try std.testing.expectEqualSlices(u8, observed.bodies[0][2..observed.lengths[0]], observed.bodies[resumed][2..observed.lengths[resumed]]);
        const header = try runtime.dns.parseHeader(observed.bodies[resumed][0..observed.lengths[resumed]]);
        try std.testing.expectEqual(@as(u16, @intCast(101 + resumed)), header.id);
        try std.testing.expectEqual(@as(u16, 200), observed.statuses[resumed]);
        const resumed_query = try runtime.buildDnsQuery(allocator, @intCast(101 + resumed), "payload.owner.test", 16);
        defer allocator.free(resumed_query);
        try answers_assert.expectTxtAnswers(observed.bodies[resumed][0..observed.lengths[resumed]], resumed_query, 160, 60, &@as([255]u8, @splat('x')));
        if (cancel_blocked) {
            try std.testing.expectEqual(@as(usize, 1), observed.closes[1]);
            try std.testing.expectEqual(@as(u32, 8), observed.codes[1]);
            try std.testing.expectEqual(partial_len, observed.lengths[1]);
        }
        try clients.queryDnsOverDohH2ExpectRcode(port, "health.owner.test", 3, 211);
        try process.stopGracefully(&child);
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    }
}

test "case: H2 exhausted connection window resumes or cancels partial responses" {
    try runConnectionWindow(false);
}

test "case: poll H2 exhausted connection window resumes or cancels partial responses" {
    try process_trace.requireSupported();
    try runConnectionWindow(true);
}
