// QUIC listener intrusive deadlines retire references and preserve timer scheduling boundaries.
const std = @import("std");
const wizdns = @import("wizdns");
const expiry = wizdns.internals.runtime.listener.datagram_expiry;

const Connection = struct {
    closed: bool = false,
    deadline_link: wizdns.runtime.intrusive_deadline_queue.Node(@This()) = .{},
    notifications: usize = 0,
    pub fn requestFlush(self: *@This()) void {
        std.debug.assert(!self.deadline_link.queued);
        self.notifications += 1;
    }
};
const Queue = expiry.Queue(Connection);

test "datagram expiry: incremental changes supersede old deadlines without duplicate entries" {
    var conns = [_]Connection{ .{}, .{}, .{} };
    var deadlines: Queue = .{};
    defer deadlines.clear();
    deadlines.update(&conns[0], 30);
    deadlines.update(&conns[1], 20);
    deadlines.update(&conns[2], 40);
    deadlines.update(&conns[0], 10);
    try std.testing.expectEqual(@as(?u64, 10), deadlines.nextExpiry());
    deadlines.update(&conns[0], 50);
    try std.testing.expectEqual(@as(?u64, 20), deadlines.nextExpiry());
    deadlines.markExpired(19);
    try std.testing.expectEqual(0, conns[1].notifications);
    deadlines.markExpired(20);
    try std.testing.expectEqual(@as(usize, 1), conns[1].notifications);
    deadlines.markExpired(20);
    deadlines.markExpired(50);
    for (conns) |conn| {
        try std.testing.expectEqual(@as(usize, 1), conn.notifications);
        try std.testing.expect(!conn.deadline_link.queued);
    }
    try std.testing.expect(deadlines.nextExpiry() == null);
}

test "datagram expiry: closed absent infinite and retired connections leave no stale timer" {
    var conns = [_]Connection{ .{}, .{}, .{}, .{} };
    var deadlines: Queue = .{};
    defer deadlines.clear();
    for (&conns) |*conn| deadlines.update(conn, 1);
    conns[0].closed = true;
    deadlines.update(&conns[0], 2);
    deadlines.update(&conns[1], null);
    deadlines.update(&conns[2], std.math.maxInt(u64));
    // A connection closed after its last update is never sent back to the protocol.
    conns[3].closed = true;
    deadlines.markExpired(1);
    for (conns) |conn| {
        try std.testing.expect(!conn.deadline_link.queued);
        try std.testing.expectEqual(@as(usize, 0), conn.notifications);
    }
    conns[0].closed = false;
    deadlines.update(&conns[0], 1);
    deadlines.remove(&conns[0]);
    // Reusing the same connection storage cannot resurrect its prior timer.
    conns[0] = .{};
    deadlines.update(&conns[0], 100);
    deadlines.markExpired(1);
    try std.testing.expectEqual(0, conns[0].notifications);
    deadlines.clear();
    try std.testing.expect(!conns[0].deadline_link.queued);
    try std.testing.expect(deadlines.nextExpiry() == null);
}

test "datagram expiry: new and updated deadlines use only connection-owned storage" {
    var conns: [257]Connection = @splat(.{});
    var deadlines: Queue = .{};
    defer deadlines.clear();
    for (&conns, 0..) |*conn, i| deadlines.update(conn, i + 1);
    try std.testing.expectEqual(257, deadlines.heap.len());
    deadlines.update(&conns[256], 0);
    deadlines.markExpired(0);
    try std.testing.expectEqual(1, conns[256].notifications);
    try std.testing.expectEqual(256, deadlines.heap.len());
    deadlines.update(&conns[256], 256);
    deadlines.markExpired(256);
    for (conns[0..256]) |conn| try std.testing.expectEqual(1, conn.notifications);
    try std.testing.expectEqual(2, conns[256].notifications);
    try std.testing.expectEqual(0, deadlines.heap.len());
}

test "datagram expiry: timeout rounds positive nanoseconds up and waits indefinitely without a deadline" {
    const Case = struct { now: u64 = 100, deadline: ?u64, expected: i32 };
    for ([_]Case{
        .{ .deadline = null, .expected = -1 },
        .{ .deadline = std.math.maxInt(u64), .expected = -1 },
        .{ .deadline = 99, .expected = 0 },
        .{ .deadline = 100, .expected = 0 },
        .{ .deadline = 101, .expected = 1 },
        .{ .deadline = 1_000_101, .expected = 2 },
        .{ .deadline = 100_000_100, .expected = 100 },
        .{ .deadline = std.math.maxInt(u64) - 1, .expected = std.math.maxInt(i32) },
    }) |case| try std.testing.expectEqual(case.expected, expiry.timeoutMsFromExpiry(case.now, case.deadline));
}
