// Production QUIC drivers resume tickets, carry maximum H3 requests, and retain borrowed sessions through cache teardown.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const ssl = wizdns.platform.bindings.ssl;
const process = @import("../../support/core/process_runner.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const async_query = @import("../../support/dns/async_query.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

fn paddedQuery(packet: []const u8) ![]u8 {
    const padded = try std.testing.allocator.alloc(u8, 65535);
    @memset(padded, 0);
    @memcpy(padded[0..packet.len], packet);
    std.mem.writeInt(u16, padded[10..12], 1, .big);
    const opt = padded[packet.len..];
    std.mem.writeInt(u16, opt[1..3], 41, .big);
    std.mem.writeInt(u16, opt[3..5], 65535, .big);
    std.mem.writeInt(u16, opt[9..11], @intCast(opt.len - 11), .big);
    std.mem.writeInt(u16, opt[11..13], 12, .big);
    std.mem.writeInt(u16, opt[13..15], @intCast(opt.len - 15), .big);
    return padded;
}

fn run(comptime http3: bool, workers: usize, comptime force_poll: bool) !void {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    const metrics_port = try process.pickEphemeralTcpPort();
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"quic","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":8,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["{s}"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9,"query_concurrency":1}}}}],
        \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["resumption.quic.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{ metrics_port, if (http3) "doh" else "doq", workers, if (http3) "h3" else "doq" });
    defer a.free(config);
    const spawn = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    var child = try spawn(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = try process.listenerPort(&tmp, "dns.log", "quic");
    var first: ?*ssl.SSL_SESSION = null;
    defer if (first) |session| ssl.SSL_SESSION_free(session);
    var previous: ?*ssl.SSL_SESSION = null;
    defer if (previous) |session| ssl.SSL_SESSION_free(session);
    {
        const Driver = if (http3) clients.doh3_driver.Doh3AsyncDriver else clients.doq_driver.DoqAsyncDriver;
        const driver = try Driver.init(std.testing.io, a, .{
            .protocol = if (http3) .doh3 else .doq,
            .request_capacity = 2,
            .address = "127.0.0.1",
            .port = port,
            .timeout_ms = 5000,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        for (0..3) |iteration| {
            var packet = try runtime.buildDnsQuery(a, @intCast(100 + iteration), "resumption.quic.test", 1);
            defer a.free(packet);
            if (http3 and iteration == 1) {
                const padded = try paddedQuery(packet);
                a.free(packet);
                packet = padded;
            }
            const response = try async_query.query(driver.asDriver(), packet, a, 5000, iteration + 1, "RESUME01".*);
            defer a.free(response);
            const validation = runtime.dns.response_validation;
            try std.testing.expectEqual(3, try validation.validateResponseMatchesExpectation(response, try validation.queryExpectation(packet)));
            const session = try @import("../../support/dns/quic_ticket.zig").acquire(driver, previous, a);
            if (previous) |old| ssl.SSL_SESSION_free(old);
            previous = session;
            try std.testing.expectEqual(1, ssl.SSL_SESSION_is_resumable(session));
            const conn = driver.client.conn.?;
            if (http3) {
                const params = wizdns.platform.bindings.quic.c.ngtcp2_conn_get_remote_transport_params2(conn.ngtcp2_conn.?).*;
                try std.testing.expectEqual(0, params.initial_max_stream_data_bidi_local);
                try std.testing.expectEqual(128 * 1024, params.initial_max_stream_data_bidi_remote);
                try std.testing.expectEqual(128 * 1024, params.initial_max_stream_data_uni);
                try std.testing.expectEqual(20 * 1024 * 1024, params.initial_max_data);
            }
            try std.testing.expectEqual(@as(c_int, if (iteration == 0) 0 else 1), ssl.SSL_session_reused(conn.ssl));
            try std.testing.expectEqual(@as(usize, 0), ssl.SSL_CTX_sess_number(driver.client.ssl_ctx));
            if (iteration == 0) {
                try std.testing.expectEqual(1, ssl.SSL_SESSION_up_ref(session));
                first = session;
            }
            try std.testing.expect(driver.client.closeIdleConnectionIfQuiescent(driver.client.quiescentCloseDeadlineNs().?));
            try std.testing.expect(driver.client.conn == null);
            const retained = driver.client.tls_session_cache.acquire().?;
            defer ssl.SSL_SESSION_free(retained);
            try std.testing.expect(retained == session);
        }
    }
    try std.testing.expectEqual(@as(u16, ssl.TLS1_3_VERSION), ssl.SSL_SESSION_get_protocol_version(first.?));
    try std.testing.expectEqual(@as(u16, ssl.TLS1_3_VERSION), ssl.SSL_SESSION_get_protocol_version(previous.?));
    var response = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
    defer response.deinit(a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, response.body, .{});
    defer parsed.deinit();
    const listener = parsed.value.object.get("listeners").?.object.get("quic").?.object;
    try std.testing.expectEqual(3, listener.get("requests").?.integer);
    try std.testing.expectEqual(3, listener.get("responses").?.integer);
    try std.testing.expectEqual(0, listener.get("inflight").?.integer);
    const stats = listener.get("connections").?.object.get("runtime").?.object;
    for ([_][]const u8{ "admission_rejected_connections", "admission_rejected_ingress_queue", "admission_rejected_result_queue", "quic_stream_rejected" }) |key| try std.testing.expectEqual(0, stats.get(key).?.integer);
    try process.stopGracefully(&child);
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
}

test "case: QUIC session tickets resume after idle replacement and outlive their cache" {
    inline for (.{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| try run(http3, workers, false);
}

test "case: poll QUIC session tickets resume after idle replacement and outlive their cache" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    inline for (.{ false, true }) |http3| for ([_]usize{ 1, 2, 4 }) |workers| try run(http3, workers, true);
}
