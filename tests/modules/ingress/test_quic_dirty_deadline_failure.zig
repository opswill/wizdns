// QUIC flush batches finish failed peers and defer new work before updating deadlines and write waiters.
const std = @import("std");
const wizdns = @import("wizdns");
const native = @import("../../support/transport/quic_connection.zig");
const connection_loop = wizdns.internals.ingress.quic.connection_loop;
const loop = wizdns.internals.runtime.listener.datagram_loop;
const Expiry = wizdns.internals.runtime.listener.datagram_expiry;
const Writes = wizdns.internals.runtime.listener.datagram_writes;
const intrusive_list = wizdns.runtime.intrusive_list;

const Connection = struct {
    dirty_conns: *intrusive_list.List(@This(), "dirty_link"),
    dirty_link: intrusive_list.Link(@This()) = .{},
    deadline_link: wizdns.runtime.intrusive_deadline_queue.Node(@This()) = .{},
    write_wait_queued: bool = false,
    write_wait_prev: ?*@This() = null,
    write_wait_next: ?*@This() = null,
    dirty_queued: bool = false,
    closed: bool = false,
    pending_packet: wizdns.internals.transport.quic.runtime.PendingPacket = .{},
    sender: *wizdns.internals.ingress.quic.send_queue.Queue.Endpoint = undefined,
    route: wizdns.internals.ingress.quic.connection_routes.Lease = undefined,
    conn: *wizdns.platform.bindings.quic.Connection = undefined,
    path_storage: wizdns.platform.bindings.quic.PathStorage = undefined,
    close_error: ?wizdns.platform.bindings.quic.c.ngtcp2_ccerr = null,
    fail: bool = false,
    exhaust_budget: bool = false,
    blocked: bool = false,
    close_peer: ?*@This() = null,
    flush_count: usize = 0,

    pub fn markClosed(self: *@This()) void {
        self.closed = true;
        self.pending_packet = .{};
    }
    pub fn requestFlush(self: *@This()) void {
        connection_loop.requestFlush(self);
    }
    pub fn handleExpiry(_: *@This(), _: u64) !void {}
    fn flush(self: *@This(), comptime _: []const u8, remaining: *usize) !void {
        self.flush_count += 1;
        if (self.exhaust_budget) remaining.* = 0;
        if (self.blocked) self.pending_packet.len = 1;
        if (self.close_peer) |peer| peer.markClosed();
        if (self.fail) return error.FlushFailed;
    }
};
const Context = struct {
    deadlines: Expiry.Queue(Connection) = .{},
    writes: Writes.Queue(Connection) = .{},
    updated: usize = 0,
    fn flush(self: *@This(), conn: *Connection) void {
        connection_loop.flushConnection("test.quic", "test", Connection.flush, conn);
        self.writes.update(conn);
        self.deadlines.update(conn, if (conn.closed) null else 100);
        self.updated += 1;
    }
};

test "ingress.quic: detached flush finishes failures and updates references before releasing its batch" {
    var dirty: intrusive_list.List(Connection, "dirty_link") = .{};
    var peers: [4]Connection = undefined;
    for (&peers) |*conn| conn.* = .{ .dirty_conns = &dirty };
    for (&peers) |*conn| conn.pending_packet.len = 1;
    const pending = try native.createPending();
    defer pending.asDriver().deinit();
    peers[0].fail = true;
    peers[0].conn = pending.client.conn.?.conn.?;
    peers[0].path_storage = pending.client.conn.?.path_storage;
    peers[1].exhaust_budget = true;
    peers[3].exhaust_budget = true;
    peers[3].blocked = true;
    peers[1].close_peer = &peers[2];
    var context: Context = .{};
    defer context.deadlines.clear();
    defer context.writes.clear();
    for (&peers) |*conn| {
        context.deadlines.update(conn, 0);
        context.writes.update(conn);
        conn.pending_packet = .{};
        conn.requestFlush();
    }
    loop.flushDirtyBatch(&dirty, &context, Context.flush);
    try std.testing.expectEqual(peers.len, context.updated);
    try std.testing.expect(peers[0].closed and peers[2].closed);
    try std.testing.expect(!peers[0].dirty_queued and !peers[2].dirty_queued);
    try std.testing.expect(!peers[0].write_wait_queued and !peers[2].write_wait_queued);
    try std.testing.expect(!peers[0].deadline_link.queued and !peers[2].deadline_link.queued);
    try std.testing.expectEqual(1, peers[0].flush_count);
    try std.testing.expectEqual(1, peers[1].flush_count);
    try std.testing.expectEqual(0, peers[2].flush_count);
    try std.testing.expectEqual(1, peers[3].flush_count);
    try std.testing.expectEqual(1, dirty.len);
    try std.testing.expect(dirty.head == &peers[1]);
    try std.testing.expect(peers[3].write_wait_queued and !peers[3].dirty_queued);
    peers[3].exhaust_budget = false;
    peers[3].blocked = false;
    peers[3].pending_packet = .{};
    peers[1].exhaust_budget = false;
    loop.flushDirtyBatch(&dirty, &context, Context.flush);
    try std.testing.expectEqual(2, peers[1].flush_count);
    try std.testing.expectEqual(0, dirty.len);
    context.deadlines.markExpired(99);
    try std.testing.expectEqual(0, dirty.len);
    context.deadlines.markExpired(100);
    try std.testing.expect(context.deadlines.nextExpiry() == null);
    context.deadlines.markExpired(100);
    try std.testing.expectEqual(2, dirty.len);
    loop.flushDirtyBatch(&dirty, &context, Context.flush);
    try std.testing.expectEqual(3, peers[1].flush_count);
    try std.testing.expectEqual(2, peers[3].flush_count);
    try std.testing.expect(!context.writes.hasPending());
}

test "ingress.quic: callbacks queue new peers and themselves only for the next detached batch" {
    const Conn = struct {
        dirty_conns: *intrusive_list.List(@This(), "dirty_link"),
        dirty_link: intrusive_list.Link(@This()) = .{},
        dirty_queued: bool = false,
        closed: bool = false,
        pending_packet: wizdns.internals.transport.quic.runtime.PendingPacket = .{},
        future: ?*@This() = null,
        calls: usize = 0,
        pub fn requestFlush(self: *@This()) void {
            connection_loop.requestFlush(self);
        }
        fn flush(_: void, self: *@This()) void {
            self.calls += 1;
            if (self.future) |future| {
                future.requestFlush();
                self.requestFlush();
            }
        }
    };
    var dirty: intrusive_list.List(Conn, "dirty_link") = .{};
    var peers: [3]Conn = undefined;
    for (&peers) |*conn| conn.* = .{ .dirty_conns = &dirty };
    peers[0].future = &peers[2];
    peers[0].requestFlush();
    peers[1].requestFlush();
    loop.flushDirtyBatch(&dirty, {}, Conn.flush);
    try std.testing.expectEqual(1, peers[0].calls);
    try std.testing.expectEqual(1, peers[1].calls);
    try std.testing.expectEqual(0, peers[2].calls);
    try std.testing.expectEqual(2, dirty.len);
    try std.testing.expect(dirty.head == &peers[2] and dirty.tail == &peers[0]);
    peers[0].future = null;
    loop.flushDirtyBatch(&dirty, {}, Conn.flush);
    try std.testing.expectEqual(2, peers[0].calls);
    try std.testing.expectEqual(1, peers[2].calls);
    try std.testing.expectEqual(0, dirty.len);
}
