// TCP terminal notifications preserve buffered responses and fail unfinished requests exactly once.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const compat = wizdns.platform.compat;
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;

test "TCP terminal: buffered response precedes EOF failure for the remaining pipeline" {
    const allocator = std.testing.allocator;
    const driver = try clients.tcp.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();
    const pair = try TcpPair.init();
    var peer_open = true;
    defer if (peer_open) compat.socket.close(pair.peer);
    driver.socket_fd = pair.local;
    driver.connected = true;
    const now = compat.time.monotonicNs();
    driver.last_used_ns = now;
    const query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 };
    for (1..3) |token| try driver.asDriver().submit(.{
        .token = token,
        .request_id = @splat('T'),
        .dns_query = &query,
        .deadline_ns = now + 5 * std.time.ns_per_s,
    }, allocator);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    try driver.asDriver().onEvent(now, .{ .writable = true }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 2), driver.requests.inflight.len);
    var queries: [2 * (2 + query.len)]u8 = undefined;
    var received: usize = 0;
    while (received < queries.len) {
        try compat.net.waitReadable(pair.peer, 1000);
        const n = try compat.net.recv(pair.peer, queries[received..], 0);
        if (n == 0) return error.UnexpectedEof;
        received += n;
    }
    var response: [2 + query.len]u8 = undefined;
    @memcpy(&response, queries[0..response.len]);
    response[4] = 0x81;
    response[5] = 0x80;
    try std.testing.expectEqual(response.len, try compat.net.send(pair.peer, &response, 0));
    compat.socket.close(pair.peer);
    peer_open = false;
    const deadline = now + 3 * std.time.ns_per_s;
    while (out.items.len < 2) {
        if (compat.time.monotonicNs() >= deadline) return error.TerminalTimeout;
        try compat.net.waitReadable(pair.local, 1000);
        try driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .terminal = true }, allocator, &out);
    }
    try std.testing.expectEqual(@as(u64, 1), out.items[0].token);
    try std.testing.expect(out.items[0].err == null);
    @memcpy(response[2..4], query[0..2]);
    try std.testing.expectEqualSlices(u8, response[2..], out.items[0].body.slice());
    try std.testing.expectEqual(@as(u64, 2), out.items[1].token);
    try std.testing.expectEqual(error.ConnectionClosed, out.items[1].err.?);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try driver.asDriver().onEvent(compat.time.monotonicNs(), .{}, allocator, &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
}

test "TCP terminal: refused connect fails without waiting for the query deadline" {
    const allocator = std.testing.allocator;
    const refused_addr = try @import("../../../support/core/port_reservation.zig").releasedTcpAddress();
    const driver = try clients.tcp.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = refused_addr.getPort(),
    });
    defer driver.asDriver().deinit();
    const now = compat.time.monotonicNs();
    try driver.asDriver().submit(.{
        .token = 9,
        .request_id = @splat('F'),
        .dns_query = &.{ 0x12, 0x34 },
        .deadline_ns = now + 30 * std.time.ns_per_s,
    }, allocator);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    try driver.asDriver().onEvent(now, .{}, allocator, &out);
    if (out.items.len == 0) {
        const fd = driver.asDriver().pollFd().?.fd;
        var fds = [_]compat.poll.pollfd{.{ .fd = fd, .events = @intCast(compat.poll.POLL.OUT), .revents = 0 }};
        // Windows can retry a refused SYN for several seconds before reporting failure.
        try std.testing.expectEqual(@as(usize, 1), try compat.poll.poll(&fds, 5000));
        try driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .terminal = true }, allocator, &out);
    }
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expect(out.items[0].err != null and out.items[0].err.? != error.Timeout);
    try std.testing.expectEqual(@as(u64, 9), out.items[0].token);
    try std.testing.expect(driver.asDriver().pollFd() == null);
}
