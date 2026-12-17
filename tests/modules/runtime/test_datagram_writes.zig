// Shared QUIC socket write wait set retains only blocked connection references.
const std = @import("std");
const Queue = @import("wizdns").internals.runtime.listener.datagram_writes.Queue;
const Pending = struct {
    active: bool = true,
    pub fn hasPending(self: *const @This()) bool {
        return self.active;
    }
};
const Conn = struct {
    closed: bool = false,
    pending_packet: Pending = .{},
    write_wait_queued: bool = false,
    write_wait_prev: ?*@This() = null,
    write_wait_next: ?*@This() = null,
    notifications: usize = 0,
    pub fn requestFlush(self: *@This()) void {
        self.notifications += 1;
    }
};

test "datagram writes: writable targets blocked peers and removes closed references before retirement" {
    var queue: Queue(Conn) = .{};
    defer queue.clear();
    var peers: [3]Conn = @splat(.{});
    for (&peers) |*peer| queue.update(peer);
    queue.update(&peers[0]);
    try std.testing.expect(queue.head == &peers[0] and queue.tail == &peers[2]);
    peers[0].closed = true;
    peers[0].pending_packet.active = false;
    peers[1].pending_packet.active = false;
    queue.notifyWritable();
    try std.testing.expectEqual(@as(usize, 0), peers[0].notifications);
    try std.testing.expectEqual(@as(usize, 0), peers[1].notifications);
    try std.testing.expectEqual(@as(usize, 1), peers[2].notifications);
    try std.testing.expect(queue.head == &peers[2] and queue.tail == &peers[2]);
    try std.testing.expect(!peers[0].write_wait_queued);
    try std.testing.expect(!peers[1].write_wait_queued);
    peers[2].pending_packet.active = false;
    queue.update(&peers[2]);
    try std.testing.expect(!queue.hasPending());
    peers[0] = .{};
    queue.update(&peers[0]);
    queue.clear();
    try std.testing.expect(!peers[0].write_wait_queued);
}

test "datagram writes: all blocked connections schedule without allocation and reuse links after clear" {
    var queue: Queue(Conn) = .{};
    defer queue.clear();
    var peers: [4096]Conn = @splat(.{});
    for (&peers) |*peer| queue.update(peer);
    for (&peers) |*peer| queue.update(peer);
    queue.notifyWritable();
    for (peers) |peer| try std.testing.expectEqual(1, peer.notifications);
    queue.remove(&peers[2048]);
    queue.remove(&peers[0]);
    queue.remove(&peers[4095]);
    try std.testing.expect(queue.head == &peers[1] and queue.tail == &peers[4094]);
    try std.testing.expect(peers[2047].write_wait_next == &peers[2049]);
    queue.clear();
    for (&peers) |*peer| {
        try std.testing.expect(!peer.write_wait_queued);
        try std.testing.expect(peer.write_wait_prev == null and peer.write_wait_next == null);
        queue.update(peer);
    }
    queue.notifyWritable();
    for (peers) |peer| try std.testing.expectEqual(2, peer.notifications);
}

test "datagram writes: a closed peer retires after losing its pending packet between notifications" {
    var queue: Queue(Conn) = .{};
    defer queue.clear();
    var closing: Conn = .{ .closed = true };
    var healthy: Conn = .{};
    queue.update(&closing);
    queue.update(&healthy);
    queue.notifyWritable();
    closing.pending_packet.active = false;
    queue.notifyWritable();
    try std.testing.expect(!closing.write_wait_queued);
    try std.testing.expect(queue.head == &healthy and queue.tail == &healthy);
    try std.testing.expectEqual(1, closing.notifications);
    try std.testing.expectEqual(2, healthy.notifications);
}

test "datagram writes: closed connection retains its terminal packet until transfer" {
    var queue: Queue(Conn) = .{};
    defer queue.clear();
    var conn: Conn = .{ .closed = true };
    queue.update(&conn);
    queue.notifyWritable();
    try std.testing.expectEqual(1, conn.notifications);
    try std.testing.expect(conn.write_wait_queued);
    conn.pending_packet.active = false;
    queue.update(&conn);
    try std.testing.expect(!queue.hasPending());
}
