// TCP and DoT idle deadlines retire unused sockets without interrupting active requests.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const compat = wizdns.platform.compat;
const pair_mod = @import("../../../support/core/tcp_pair.zig");

test "TCP and DoT: idle deadline wakes retirement and is absent while requests remain" {
    const allocator = std.testing.allocator;
    inline for (.{ clients.tcp.TcpAsyncDriver, clients.dot.DotAsyncDriver }) |Driver| {
        const is_tls = Driver == clients.dot.DotAsyncDriver;
        const driver = try Driver.init(allocator, .{
            .protocol = if (is_tls) .dot else .tcp,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = if (is_tls) 853 else 53,
            .tls_config = if (is_tls) .{ .server_name = "localhost" } else null,
        });
        defer driver.asDriver().deinit();
        const pair = try pair_mod.TcpPair.init();
        defer compat.socket.close(pair.peer);
        driver.socket_fd = pair.local;
        // A supplied turn before expiry must not be overridden by the real clock.
        driver.last_used_ns = 0;
        if (is_tls) driver.phase = .active else driver.connected = true;
        const api = driver.asDriver();
        const deadline = api.nextDeadlineNs() orelse return error.MissingIdleDeadline;
        try std.testing.expect(deadline > driver.last_used_ns);
        try std.testing.expectEqual(deadline, api.nextDeadlineNs().?);
        try std.testing.expectEqual(pair.local, api.pollFd().?.fd);

        // Pending work must replace the idle timer, even with a later request deadline.
        try api.submit(.{ .token = 1, .request_id = @splat(1), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = deadline + std.time.ns_per_s }, allocator);
        try std.testing.expectEqual(deadline + std.time.ns_per_s, api.nextDeadlineNs().?);
        _ = try driver.requests.moveNext();
        try std.testing.expectEqual(deadline + std.time.ns_per_s, api.nextDeadlineNs().?);
        const last_used = driver.last_used_ns;
        driver.last_used_ns = 0;
        try std.testing.expect(api.metrics().multiplexed_connection_ready);
        driver.last_used_ns = last_used;
        // Cleanup in-flight test state without sending a query or fabricating a TLS handshake.
        driver.requests.cancel(driver.requests.inflight.head.?.token);
        driver.requests.failAll(error.Stopping);
        try std.testing.expectEqual(deadline, api.nextDeadlineNs().?);

        var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try api.onTimeout(deadline - 1, allocator, &out);
        try std.testing.expectEqual(pair.local, driver.socket_fd.?);
        try api.onTimeout(deadline, allocator, &out);
        try std.testing.expect(driver.socket_fd == null);
        try std.testing.expect(api.pollFd() == null);
        try std.testing.expect(api.nextDeadlineNs() == null);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try api.onTimeout(deadline, allocator, &out);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
    }
}

test "TCP and DoT request deadlines follow insertion cancellation and queue transfer" {
    const allocator = std.testing.allocator;
    inline for (.{ clients.tcp.TcpAsyncDriver, clients.dot.DotAsyncDriver }) |Driver| {
        const is_tls = Driver == clients.dot.DotAsyncDriver;
        const driver = try Driver.init(allocator, .{
            .protocol = if (is_tls) .dot else .tcp,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = if (is_tls) 853 else 53,
            .tls_config = if (is_tls) .{ .server_name = "localhost" } else null,
        });
        defer driver.asDriver().deinit();
        const api = driver.asDriver();
        try std.testing.expect(api.nextDeadlineNs() == null);
        for ([_]u64{ 300, 100, 200 }, 1..) |deadline, token| {
            try api.submit(.{ .token = token, .request_id = @splat(0), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = deadline }, allocator);
            try std.testing.expectEqual(@as(?u64, if (token == 1) 300 else 100), api.nextDeadlineNs());
        }
        api.cancel(2);
        try std.testing.expectEqual(@as(?u64, 200), api.nextDeadlineNs());
        _ = try driver.requests.moveNext();
        try std.testing.expectEqual(@as(?u64, 200), api.nextDeadlineNs());
        // In-flight cancellation must retain its framing deadline until bytes are consumed.
        const active = driver.requests.inflight.head.?;
        api.cancel(active.token);
        try std.testing.expectEqual(@as(?u64, 200), api.nextDeadlineNs());
        api.cancel(3);
        try std.testing.expectEqual(@as(?u64, 300), api.nextDeadlineNs());
    }
}
