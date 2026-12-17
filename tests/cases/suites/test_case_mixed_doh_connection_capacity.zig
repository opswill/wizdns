// Mixed DoH transports retain one shared connection credit after query completion.
const std = @import("std");
const process = @import("../../support/core/process_runner.zig");
const ports = @import("../../support/core/port_reservation.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const tls = @import("../../support/tls/fixtures.zig");
const async_query = @import("../../support/dns/async_query.zig");
const runtime = @import("../support/dns_client_runtime.zig");

test "case: mixed DoH connection admission includes idle H3 connections and rejects TCP handshakes" {
    const a = std.testing.allocator;
    var reservation = try ports.reserve(1);
    defer reservation[0].deinit();
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    const cfg = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
        \\"listeners":[{{"name":"mixed","protocol":"doh","address":"127.0.0.1","port":{d},"worker_count":4,"query_concurrency":1,
        \\"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2","h3"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"local","request":[{{"match":{{"qname":{{"suffix":[".local.test"]}}}},"actions":[{{"reply":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{reservation[0].port});
    defer a.free(cfg);
    reservation[0].deinit();
    var child = try process.spawnWithConfig(&tmp, "config.json", cfg);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    var driver = try runtime.client_factory.createAsyncDriver(std.testing.io, a, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = reservation[0].port,
        .tls_config = .{ .insecure_skip_verify = true, .min_version = .tls_1_3 },
        .timeout_ms = 5000,
    });
    defer driver.deinit();
    const packet = try runtime.buildDnsQuery(a, 7, "idle.local.test", 1);
    defer a.free(packet);
    const response = try async_query.query(driver, packet, a, 5000, 1, "MIXED001".*);
    defer a.free(response);
    const rcode = try runtime.dns.response_validation.validateResponseMatchesExpectation(response, try runtime.dns.response_validation.queryExpectation(packet));
    try std.testing.expectEqual(3, rcode);
    // The completed query releases Q while its reusable H3 connection retains storage.
    const fd = try runtime.connectLoopbackTcp(reservation[0].port, 2000, null);
    defer runtime.socket.close(fd);
    try runtime.net.waitSocketUntil(fd, @intCast(runtime.poll.POLL.IN), runtime.net.makeDeadlineNs(2000));
    var byte: [1]u8 = undefined;
    const n = runtime.net.recv(fd, &byte, 0) catch |err| switch (err) {
        error.ConnectionReset => 0,
        else => return err,
    };
    try std.testing.expectEqual(0, n);
    try process.stopGracefully(&child);
}
