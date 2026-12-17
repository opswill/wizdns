// H2-only listeners reject absent or unsupported ALPN and release the original connection credit.
const std = @import("std");
const process = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const async_query = @import("../../support/dns/async_query.zig");

fn expectRejected(port: u16, offered: ?[]const []const u8) !void {
    const a = std.testing.allocator;
    const fd = try runtime.connectLoopbackTcp(port, 2000, null);
    defer runtime.socket.close(fd);
    var context = try runtime.tls_context.TLSContext.init(a, .{ .insecure_skip_verify = true, .alpn_protocols = offered }, false);
    defer context.deinit();
    var session = try runtime.tls_context.TLSSession.init(&context, fd, null);
    defer session.deinit();
    try runtime.transport_io.tlsHandshakeClient(&session, 2000);
    try std.testing.expectEqualStrings("", session.getSelectedAlpn());
    var byte: [1]u8 = undefined;
    try std.testing.expectError(error.EndOfStream, runtime.transport_io.tlsReadExact(&session, &byte, runtime.net.makeDeadlineNs(2000)));
}

test "case: H2-only routers reject missing and H1 ALPN without retaining connection credits" {
    const a = std.testing.allocator;
    for ([_]usize{ 1, 2, 4 }) |workers| for ([_]?[]const []const u8{ null, &.{"http/1.1"} }) |offered| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls.writeDefaultTlsFixtures(&tmp);
        const metrics_port = try process.pickEphemeralTcpPort();
        const config = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
            \\"listeners":[{{"name":"only-h2","protocol":"doh","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2"]}}}}],
            \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
            \\"rules":[{{"name":"local","request":[{{"match":{{"qname":{{"full":["local.alpn.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{ metrics_port, workers, 2 * workers });
        defer a.free(config);
        var child = try process.spawnWithConfig(&tmp, "config.json", config);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        const port = try process.listenerPort(&tmp, "dns.log", "only-h2");
        for (0..workers) |_| try expectRejected(port, offered);
        var drivers: [4]runtime.client_mod.async_driver.AsyncDriver = undefined;
        var initialized: usize = 0;
        defer for (drivers[0..initialized]) |driver| driver.deinit();
        const packet = try runtime.buildDnsQuery(a, 7, "local.alpn.test", 1);
        defer a.free(packet);
        // One full round returns to every router owner after its rejected connection was destroyed.
        for (drivers[0..workers]) |*driver| {
            driver.* = try runtime.client_factory.createAsyncDriver(std.testing.io, a, .{
                .protocol = .doh2,
                .request_capacity = 4,
                .address = "127.0.0.1",
                .port = port,
                .tls_config = .{ .insecure_skip_verify = true },
                .timeout_ms = 2000,
            });
            initialized += 1;
            const response = try async_query.query(driver.*, packet, a, 2000, 1, "ALPN0001".*);
            defer a.free(response);
            try std.testing.expectEqual(3, try runtime.dns.response_validation.validateResponseMatchesExpectation(response, try runtime.dns.response_validation.queryExpectation(packet)));
        }
        var response = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
        defer response.deinit(a);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, response.body, .{});
        defer parsed.deinit();
        const listener = parsed.value.object.get("listeners").?.object.get("only-h2").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(workers)), listener.get("requests").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(workers)), listener.get("responses").?.integer);
        try std.testing.expectEqual(0, listener.get("inflight").?.integer);
        const snapshot = listener.get("connections").?.object.get("runtime").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(workers)), snapshot.get("active_units").?.integer);
        try std.testing.expectEqual(0, snapshot.get("admission_rejected_connections").?.integer);
        try std.testing.expectEqual(0, snapshot.get("admission_rejected_ingress_queue").?.integer);
        try process.stopGracefully(&child);
    };
}
