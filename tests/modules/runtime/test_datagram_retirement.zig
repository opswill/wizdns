// QUIC retirement skips live peers and releases closed connections only after all references drain.
const std = @import("std");
const Queue = @import("wizdns").internals.runtime.listener.datagram_retirement.Queue;
const Conn = struct {
    closed: bool = false,
    pending_packet: @import("wizdns").internals.transport.quic.runtime.PendingPacket = .{},
    dirty_queued: bool = false,
    pending_jobs: std.atomic.Value(u32) = .init(0),
    retirement_next: ?*Conn = null,
    retirement_queue: ?*Queue(Conn) = null,
    unregistered: bool = false,
    destroyed: bool = false,

    fn close(self: *@This()) void {
        if (self.closed) return;
        self.closed = true;
        self.retirement_queue.?.append(self);
    }
    fn unregister(_: void, self: *@This()) void {
        std.debug.assert(self.retirement_queue == null and self.retirement_next == null);
        self.unregistered = true;
    }
    fn destroy(self: *@This()) void {
        std.debug.assert(self.unregistered and !self.destroyed);
        self.destroyed = true;
    }
};

test "datagram retirement: pending and dirty references delay release while other candidates retire" {
    var queue: Queue(Conn) = .{};
    defer queue.clear();
    var peers: [4]Conn = @splat(.{});
    for (&peers) |*peer| {
        peer.retirement_queue = &queue;
    }
    peers[0].pending_jobs.store(1, .release);
    peers[1].dirty_queued = true;
    for (peers[0..3]) |*peer| peer.close();
    peers[0].close(); // Repeated close must not insert a second queue link.
    try std.testing.expectEqual(@as(usize, 1), queue.cleanup({}, Conn.unregister, Conn.destroy));
    try std.testing.expect(peers[2].destroyed);
    try std.testing.expect(!peers[3].closed and !peers[3].unregistered);
    try std.testing.expect(queue.tail == &peers[1]);
    peers[0].pending_jobs.store(0, .release);
    try std.testing.expectEqual(@as(usize, 1), queue.cleanup({}, Conn.unregister, Conn.destroy));
    try std.testing.expect(queue.head == &peers[1]);
    peers[1].dirty_queued = false;
    try std.testing.expectEqual(@as(usize, 1), queue.cleanup({}, Conn.unregister, Conn.destroy));
    try std.testing.expect(queue.head == null and queue.tail == null);
    peers[3].close();
    try std.testing.expectEqual(@as(usize, 1), queue.cleanup({}, Conn.unregister, Conn.destroy));
    for (peers) |peer| try std.testing.expect(peer.destroyed);
}

test "datagram retirement: shutdown clears borrowed queue links without destroying retained connections" {
    var queue: Queue(Conn) = .{};
    var peers: [2]Conn = @splat(.{});
    for (&peers) |*peer| {
        peer.retirement_queue = &queue;
        peer.pending_jobs.store(1, .release);
        peer.close();
    }
    queue.clear();
    try std.testing.expect(queue.head == null and queue.tail == null);
    for (&peers) |*peer| {
        try std.testing.expect(peer.retirement_queue == null and peer.retirement_next == null);
        try std.testing.expect(!peer.destroyed and !peer.unregistered);
    }
}

test "datagram retirement: terminal packet holds its connection until snapshot transfer or shutdown discard" {
    var queue: Queue(Conn) = .{};
    defer queue.clear();
    var conn: Conn = .{ .retirement_queue = &queue };
    conn.close();
    conn.pending_packet.len = 1;
    try std.testing.expectEqual(0, queue.cleanup({}, Conn.unregister, Conn.destroy));
    try std.testing.expect(!conn.destroyed);
    conn.pending_packet = .{};
    try std.testing.expectEqual(1, queue.cleanup({}, Conn.unregister, Conn.destroy));
    try std.testing.expect(conn.destroyed);
}
