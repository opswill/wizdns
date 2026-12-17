// Expired queued stream queries must complete without starting a connection.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const socket = wizdns.platform.compat.socket;
const address = wizdns.platform.compat.dns_resolve;
const time = wizdns.platform.compat.time;

test "outbound TCP DoT DoH1 and DoH2: expired pending requests do not connect on timeout" {
    const allocator = std.testing.allocator;
    var local = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(listener);
    try socket.bind(listener, local.sockaddrConst(), local.getOsSockLen());
    try socket.listen(listener, 2);
    try socket.getsockname(listener, local.sockaddrMut(), &local.len);

    inline for (.{ clients.tcp.TcpAsyncDriver, clients.dot.DotAsyncDriver, clients.doh1_driver.Doh1AsyncDriver, clients.doh2_driver.DohAsyncDriver }) |Driver| {
        const config: clients.protocol.ProtocolConfig = .{
            .protocol = if (Driver == clients.tcp.TcpAsyncDriver) .tcp else if (Driver == clients.dot.DotAsyncDriver) .dot else if (Driver == clients.doh1_driver.Doh1AsyncDriver) .doh1 else .doh2,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = local.getPort(),
            .tls_config = .{ .insecure_skip_verify = true },
        };
        const driver = if (Driver == clients.doh1_driver.Doh1AsyncDriver or Driver == clients.doh2_driver.DohAsyncDriver)
            try Driver.init(std.testing.io, allocator, config)
        else
            try Driver.init(allocator, config);
        defer driver.asDriver().deinit();
        const now = time.monotonicNs();
        try driver.asDriver().submit(.{
            .token = 1,
            .request_id = @splat('T'),
            .dns_query = &.{ 0x12, 0x34 },
            .deadline_ns = now -| 1,
        }, allocator);
        var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try driver.asDriver().onTimeout(now, allocator, &out);
        try std.testing.expectEqual(@as(usize, 1), out.items.len);
        try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
        const connection = if (Driver == clients.doh1_driver.Doh1AsyncDriver or Driver == clients.doh2_driver.DohAsyncDriver) &driver.client else driver;
        try std.testing.expect(connection.socket_fd == null);
        try std.testing.expect(driver.asDriver().pollFd() == null);
        try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
        try std.testing.expectError(error.WouldBlock, socket.accept(listener, null, null));
    }
}

test "outbound TCP: expiry or cancellation of last pending query closes connection setup" {
    const allocator = std.testing.allocator;
    for ([_]bool{ false, true }) |cancel| {
        var local = address.initIp4(.{ 127, 0, 0, 1 }, 0);
        const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
        defer socket.close(listener);
        try socket.bind(listener, local.sockaddrConst(), local.getOsSockLen());
        try socket.listen(listener, 1);
        try socket.getsockname(listener, local.sockaddrMut(), &local.len);
        const driver = try clients.tcp.TcpAsyncDriver.init(allocator, .{
            .protocol = .tcp,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = local.getPort(),
        });
        defer driver.asDriver().deinit();
        const now = time.monotonicNs();
        const deadline = now + std.time.ns_per_s;
        try driver.asDriver().submit(.{
            .token = 1,
            .request_id = @splat('T'),
            .dns_query = &.{ 0x12, 0x34 },
            .deadline_ns = deadline,
        }, allocator);
        var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try driver.asDriver().onEvent(now, .{}, allocator, &out);
        try std.testing.expect(driver.connecting);
        try std.testing.expect(driver.socket_fd != null);
        if (cancel) {
            driver.asDriver().cancel(1);
            try driver.asDriver().onEvent(now, .{}, allocator, &out);
            try std.testing.expectEqual(@as(usize, 0), out.items.len);
        } else {
            try driver.asDriver().onTimeout(deadline, allocator, &out);
            try std.testing.expectEqual(@as(usize, 1), out.items.len);
            try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
        }
        try std.testing.expect(!driver.connecting);
        try std.testing.expect(driver.socket_fd == null);
        try std.testing.expect(driver.asDriver().pollFd() == null);
        try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
    }
}

test "outbound DoH2: cancellation closes unfinished connection and releases pending requests" {
    const allocator = std.testing.allocator;
    var local = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(listener);
    try socket.bind(listener, local.sockaddrConst(), local.getOsSockLen());
    try socket.listen(listener, 1);
    try socket.getsockname(listener, local.sockaddrMut(), &local.len);
    const driver = try clients.doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = local.getPort(),
        .tls_config = .{ .insecure_skip_verify = true },
    });
    defer driver.asDriver().deinit();
    const now = time.monotonicNs();
    try driver.asDriver().submit(.{
        .token = 1,
        .request_id = @splat('T'),
        .dns_query = &.{ 0x12, 0x34 },
        .deadline_ns = now + std.time.ns_per_s,
    }, allocator);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onEvent(now, .{}, allocator, &out);
    try std.testing.expect(driver.client.socket_fd != null);
    driver.asDriver().cancel(1);
    try driver.asDriver().onEvent(now, .{}, allocator, &out);
    try std.testing.expect(driver.client.socket_fd == null);
    try std.testing.expectEqual(@as(usize, 0), driver.client.pending_streams.len);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
}

test "outbound DoH2: canceled pending tail is reaped before connection setup finishes" {
    const allocator = std.testing.allocator;
    const driver = try clients.doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .insecure_skip_verify = true },
    });
    defer driver.asDriver().deinit();
    const now = time.monotonicNs();
    for (1..4) |token| {
        try driver.asDriver().submit(.{
            .token = token,
            .request_id = @splat('T'),
            .dns_query = &.{ 0x12, 0x34 },
            .deadline_ns = now + std.time.ns_per_s,
        }, allocator);
    }
    // No readiness and no socket: keep connection setup suspended locally.
    driver.client.phase = .connecting;
    driver.asDriver().cancel(2);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    driver.client.allocator = failing.allocator();
    defer driver.client.allocator = allocator;
    try driver.asDriver().onEvent(now, .{}, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(u64, 2), out.items[0].token);
    try std.testing.expectEqual(@as(usize, 2), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 2), driver.client.pending_streams.len);
    try std.testing.expectEqual(@as(usize, 1), driver.client.pending_streams.head.?.token);
    try std.testing.expectEqual(@as(usize, 3), driver.client.pending_streams.head.?.pending_link.next.?.token);
}
