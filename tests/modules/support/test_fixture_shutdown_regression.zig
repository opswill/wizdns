// Scripted HTTP delays remain interruptible when a fixture is stopped after receiving a request.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const Server = @import("../../cases/support/http_fixture_server.zig").SequencedHttpServer;
const stream_io = @import("../../cases/support/dns_client_runtime.zig");

test "support: stopping an HTTP fixture interrupts a long scripted response delay" {
    var server: Server = .{};
    try server.init(std.testing.allocator, &.{.{ .delay_ms = 60_000, .body = "ok" }});
    var stopped = false;
    defer if (!stopped) server.deinit();
    const peer = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.STREAM, compat.socket.IPPROTO.TCP);
    defer compat.socket.close(peer);
    const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, server.port);
    const deadline = compat.net.makeDeadlineNs(5000);
    compat.socket.connect(peer, address.sockaddrConst(), address.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        else => return err,
    };
    try compat.net.waitConnect(peer, deadline);
    try stream_io.sendAll(peer, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", deadline);
    while (server.request_total.load(.seq_cst) == 0) {
        _ = try compat.net.remainingMs(deadline);
        try std.Thread.yield();
    }
    const start = compat.time.monotonicNs();
    server.deinit();
    stopped = true;
    try std.testing.expect(compat.time.monotonicNs() - start < 2 * std.time.ns_per_s);
    try std.testing.expectEqual(@as(u32, 1), server.request_total.load(.seq_cst));
    try std.testing.expect(server.thread == null);
    try std.testing.expect(server.listen_fd == null);
}

test "support: stopping a UDP fixture interrupts every scripted response delay" {
    const fixtures = @import("../../support/scenario_fixtures.zig");
    for ([_]fixtures.QueryBehavior{
        .{ .reject = .{ .rcode = 3, .delay_ms = 60_000 } },
        .{ .fixed_a = .{ .ip = .{ 1, 2, 3, 4 }, .delay_ms = 60_000 } },
        .{ .fixed_aaaa = .{ .ip = @splat(0), .delay_ms = 60_000 } },
    }) |behavior| {
        var server: fixtures.CountingUdpServer = .{};
        try server.init(0, behavior);
        var stopped = false;
        defer if (!stopped) server.deinit();
        const fd = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
        defer compat.socket.close(fd);
        const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, server.port);
        const packet = try fixtures.buildDnsQuery(std.testing.allocator, 1, "stop.fixture.test", 1);
        defer std.testing.allocator.free(packet);
        try std.testing.expectEqual(packet.len, try compat.net.sendto(fd, packet, 0, address.sockaddrConst(), address.getOsSockLen()));
        const deadline = compat.net.makeDeadlineNs(5000);
        while (server.queryCount() == 0) {
            _ = try compat.net.remainingMs(deadline);
            try std.Thread.yield();
        }
        const start = compat.time.monotonicNs();
        server.deinit();
        stopped = true;
        try std.testing.expect(compat.time.monotonicNs() - start < 2 * std.time.ns_per_s);
        try std.testing.expectEqual(@as(u32, 1), server.queryCount());
        try std.testing.expect(server.thread == null);
    }
}
