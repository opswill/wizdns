// HTTP/1 deferred work preserves batch boundaries across synchronous connection destruction.
const std = @import("std");
const wizdns = @import("wizdns");
const ConnectionIndex = wizdns.runtime.listener.connection_index.Index;
const work = wizdns.internals.ingress.doh.h1_poller_work;
const lists = wizdns.runtime.intrusive_list;

const Connection = struct {
    id: usize,
    slot_index: ?usize = 1,
    deferred_io: ?enum { read, write } = null,
    deferred_state: enum { none, queued, batch } = .none,
    deferred_link: lists.Link(@This()) = .{},
    closed: std.atomic.Value(bool) = .init(false),
    cancel_peer: ?*@This() = null,
    requeue: bool = false,
    destroy_self: bool = false,
};

const Loop = struct {
    deferred: lists.List(Connection, "deferred_link") = .{},
    deferred_batch: lists.List(Connection, "deferred_link") = .{},
    connections_index: ConnectionIndex,
    driven: std.ArrayList(usize) = .empty,
    finalized: usize = 0,

    fn init(capacity: usize) !@This() {
        return .{ .connections_index = ConnectionIndex.initShared(try wizdns.runtime.listener.connection_index.Storage.create(std.testing.allocator, capacity)) };
    }

    fn create(self: *@This(), id: usize) !*Connection {
        const conn = try std.testing.allocator.create(Connection);
        errdefer std.testing.allocator.destroy(conn);
        conn.* = .{ .id = id };
        try self.connections_index.add(conn);
        return conn;
    }

    fn destroy(self: *@This(), conn: *Connection) void {
        work.cancelDeferred(self, conn);
        std.debug.assert(conn.deferred_link.prev == null and conn.deferred_link.next == null);
        std.debug.assert(self.connections_index.remove(conn));
        std.testing.allocator.destroy(conn);
    }

    fn deinit(self: *@This()) void {
        while (self.connections_index.tree.getMin()) |node| {
            const conn: *Connection = @ptrFromInt(node.key);
            self.destroy(conn);
        }
        self.connections_index.storage.destroy();
        self.driven.deinit(std.testing.allocator);
        std.debug.assert(self.deferred.len == 0 and self.deferred_batch.len == 0);
    }

    fn drive(self: *@This(), conn: *Connection) void {
        std.debug.assert(conn.deferred_io == .write);
        conn.deferred_io = null;
        self.driven.appendAssumeCapacity(conn.id);
        if (conn.cancel_peer) |peer| {
            conn.cancel_peer = null;
            self.destroy(peer);
        }
        if (conn.requeue) work.deferReady(self, conn, .write);
        if (conn.destroy_self) self.destroy(conn);
    }

    fn finalize(self: *@This(), conn: *Connection) void {
        std.debug.assert(self.connections_index.contains(conn));
        self.finalized += 1;
    }
};

test "HTTP1 deferred batch excludes self requeue after destroying another batch connection" {
    var loop = try Loop.init(3);
    defer loop.deinit();
    try loop.driven.ensureTotalCapacity(std.testing.allocator, 4);
    const first = try loop.create(1);
    const peer = try loop.create(2);
    const future = try loop.create(3);
    first.cancel_peer = peer;
    first.requeue = true;
    work.deferReady(&loop, first, .read);
    work.deferReady(&loop, peer, .write);
    work.deferReady(&loop, future, .write);
    work.deferReady(&loop, first, .write);
    try std.testing.expectEqual(@as(usize, 3), loop.deferred.len);

    work.processDeferred(&loop, 2, Loop.drive, Loop.finalize);
    try std.testing.expectEqualSlices(usize, &.{1}, loop.driven.items);
    try std.testing.expectEqual(@as(usize, 2), loop.deferred.len);
    try std.testing.expectEqual(@as(usize, 0), loop.deferred_batch.len);
    try std.testing.expect(loop.deferred.head == future and loop.deferred.tail == first);

    first.requeue = false;
    work.processDeferred(&loop, 2, Loop.drive, Loop.finalize);
    try std.testing.expectEqualSlices(usize, &.{ 1, 3, 1 }, loop.driven.items);
    try std.testing.expectEqual(@as(usize, 3), loop.finalized);
    try std.testing.expectEqual(@as(usize, 0), loop.deferred.len);
    try std.testing.expect(first.deferred_link.prev == null and first.deferred_link.next == null);
}

test "HTTP1 deferred callbacks can destroy current and future nodes before slot reuse" {
    var loop = try Loop.init(3);
    defer loop.deinit();
    try loop.driven.ensureTotalCapacity(std.testing.allocator, 2);
    const first = try loop.create(1);
    const closed = try loop.create(2);
    const future = try loop.create(3);
    first.cancel_peer = future;
    first.destroy_self = true;
    closed.closed.store(true, .release);
    for ([_]*Connection{ first, closed, future }) |conn| work.deferReady(&loop, conn, .write);

    work.processDeferred(&loop, 1, Loop.drive, Loop.finalize);
    try std.testing.expectEqualSlices(usize, &.{1}, loop.driven.items);
    try std.testing.expectEqual(@as(usize, 0), loop.finalized);
    try std.testing.expectEqual(@as(usize, 1), loop.deferred.len);
    work.processDeferred(&loop, 4, Loop.drive, Loop.finalize);
    try std.testing.expectEqual(@as(usize, 1), loop.finalized);
    try std.testing.expectEqual(@as(usize, 0), loop.deferred.len);

    const replacement = try loop.create(4);
    work.deferReady(&loop, replacement, .write);
    work.cancelDeferred(&loop, replacement);
    replacement.slot_index = null;
    work.deferReady(&loop, replacement, .read);
    try std.testing.expect(replacement.deferred_io == null);
    try std.testing.expectEqual(@as(usize, 0), loop.deferred.len);
    replacement.slot_index = 1;
    work.deferReady(&loop, replacement, .write);
    work.processDeferred(&loop, 4, Loop.drive, Loop.finalize);
    try std.testing.expectEqualSlices(usize, &.{ 1, 4 }, loop.driven.items);
}
