// QUIC dirty scheduling coalesces stable nodes and propagates per-connection flush failures.
const std = @import("std");
const wizdns = @import("wizdns");
const native = @import("../../support/transport/quic_connection.zig");
const connection_loop = wizdns.internals.ingress.quic.connection_loop;
const intrusive_list = wizdns.runtime.intrusive_list;

const Connection = struct {
    dirty_conns: *intrusive_list.List(@This(), "dirty_link"),
    dirty_link: intrusive_list.Link(@This()) = .{},
    dirty_queued: bool = false,
    closed: bool = false,
    pending_packet: wizdns.internals.transport.quic.runtime.PendingPacket = .{},
    sender: *wizdns.internals.ingress.quic.send_queue.Queue.Endpoint = undefined,
    route: wizdns.internals.ingress.quic.connection_routes.Lease = undefined,
    conn: *wizdns.platform.bindings.quic.Connection = undefined,
    path_storage: wizdns.platform.bindings.quic.PathStorage = undefined,
    close_error: ?wizdns.platform.bindings.quic.c.ngtcp2_ccerr = null,
    fail_flush: bool = false,
    flush_count: usize = 0,

    pub fn markClosed(self: *@This()) void {
        self.closed = true;
        self.pending_packet = .{};
    }
    pub fn requestFlush(self: *@This()) void {
        connection_loop.requestFlush(self);
    }
    pub fn handleExpiry(_: *@This(), _: u64) !void {}
    fn flush(self: *@This(), comptime _: []const u8, _: *usize) !void {
        self.flush_count += 1;
        if (self.fail_flush) return error.FlushFailed;
    }
};

test "ingress.quic: dirty queue coalesces stable records without a request allocator" {
    var dirty: intrusive_list.List(Connection, "dirty_link") = .{};
    var peers: [257]Connection = undefined;
    for (&peers) |*conn| {
        conn.* = .{ .dirty_conns = &dirty };
        for (0..3) |_| conn.requestFlush();
    }
    try std.testing.expectEqual(peers.len, dirty.len);
    for (&peers) |*conn| {
        try std.testing.expect(dirty.pop().? == conn);
        try std.testing.expect(conn.dirty_queued);
        conn.dirty_queued = false;
        try std.testing.expect(conn.dirty_link.prev == null and conn.dirty_link.next == null);
        conn.markClosed();
        conn.requestFlush();
    }
    try std.testing.expectEqual(0, dirty.len);
}

test "ingress.quic: flush closes a failed peer once and leaves a healthy peer open" {
    var dirty: intrusive_list.List(Connection, "dirty_link") = .{};
    var healthy: Connection = .{ .dirty_conns = &dirty };
    const pending = try native.createPending();
    defer pending.asDriver().deinit();
    var failed: Connection = .{ .dirty_conns = &dirty, .fail_flush = true };
    failed.conn = pending.client.conn.?.conn.?;
    failed.path_storage = pending.client.conn.?.path_storage;
    connection_loop.flushConnection("test.quic", "test", Connection.flush, &healthy);
    try std.testing.expect(!healthy.closed and healthy.flush_count == 1);
    connection_loop.flushConnection("test.quic", "test", Connection.flush, &failed);
    try std.testing.expect(failed.closed);
    try std.testing.expect(failed.close_error != null);
    try std.testing.expectEqual(wizdns.platform.bindings.quic.c.NGTCP2_INTERNAL_ERROR, failed.close_error.?.error_code);
    connection_loop.flushConnection("test.quic", "test", Connection.flush, &failed);
    try std.testing.expectEqual(1, failed.flush_count);
}

test "ingress.quic: terminal packet survives a full snapshot queue and transfers once without protocol work" {
    const Queue = wizdns.internals.ingress.quic.send_queue.Queue;
    const queue = try Queue.create(std.testing.allocator, 1, 1);
    defer queue.destroy();
    const remote = wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 12345);
    const route: wizdns.internals.ingress.quic.connection_routes.Lease = .{ .incarnation = 1, .generation = 1, .slot = 0, .owner = 0 };
    const sender = &queue.endpoints[0];
    try std.testing.expect(try sender.send(route, &remote.storage, remote.len, "busy"));
    var dirty: intrusive_list.List(Connection, "dirty_link") = .{};
    var conn: Connection = .{ .dirty_conns = &dirty, .closed = true, .sender = sender, .route = route };
    conn.pending_packet.remote = remote.storage;
    conn.pending_packet.remote_len = remote.len;
    conn.pending_packet.len = 5;
    @memcpy(conn.pending_packet.data[0..5], "close");
    conn.requestFlush();
    try std.testing.expect(dirty.pop().? == &conn);
    conn.dirty_queued = false;
    connection_loop.flushConnection("test.quic", "test", Connection.flush, &conn);
    try std.testing.expect(conn.pending_packet.hasPending() and sender.blocked);
    try std.testing.expectEqual(0, conn.flush_count);
    _ = queue.next().?;
    queue.finish(null);
    try std.testing.expect(!sender.blocked);
    connection_loop.flushConnection("test.quic", "test", Connection.flush, &conn);
    try std.testing.expect(!conn.pending_packet.hasPending());
    const packet = queue.next().?;
    try std.testing.expectEqualSlices(u8, "close", packet.bytes[0..packet.len]);
    try std.testing.expectEqual(route, packet.route);
    queue.finish(null);
    try std.testing.expectEqual(0, queue.usedCount());
    connection_loop.flushConnection("test.quic", "test", Connection.flush, &conn);
    try std.testing.expect(queue.next() == null);
    try std.testing.expectEqual(0, conn.flush_count);
}

test "ingress.quic: idle expiry closes without a terminal error packet" {
    const q = wizdns.platform.bindings.quic;
    const pending = try native.createPending();
    defer pending.asDriver().deinit();
    var dirty: intrusive_list.List(Connection, "dirty_link") = .{};
    var conn: Connection = .{ .dirty_conns = &dirty, .conn = pending.client.conn.?.conn.?, .path_storage = pending.client.conn.?.path_storage };
    const params = q.c.ngtcp2_conn_get_local_transport_params2(conn.conn);
    const deadline = q.timestamp() + params.*.max_idle_timeout + 1;
    try wizdns.internals.transport.quic.runtime.handleConnectionExpiry(&conn, "test.quic", "test", deadline);
    try std.testing.expect(conn.closed);
    try std.testing.expect(conn.close_error == null);
    try std.testing.expect(!conn.pending_packet.hasPending());
}
