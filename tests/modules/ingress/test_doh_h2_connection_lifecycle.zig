// HTTP/2 owner-thread cleanup after EOF.
const std = @import("std");
const wizdns = @import("wizdns");
const ConnectionIndex = wizdns.runtime.listener.connection_index.Index;
const ConnectionStorage = wizdns.runtime.listener.connection_index.Storage;
const h2 = wizdns.internals.ingress.doh;
const Conn = struct {
    closed: std.atomic.Value(bool) = .init(false),
    peer_closed: bool = false,
    tls_session: struct {
        records: ?[]const []const u8 = null,
        next: usize = 0,
        pub fn hasPendingPlaintext(self: *@This()) bool {
            return self.records == null;
        }
        pub fn read(self: *@This(), buffer: []u8) anyerror!usize {
            const records = self.records orelse return 0;
            if (self.next == records.len) return error.WouldBlockRead;
            const record = records[self.next];
            self.next += 1;
            @memcpy(buffer[0..record.len], record);
            return record.len;
        }
    } = .{},
    session: ?*wizdns.platform.bindings.http2.nghttp2_session = null,
    pending_send_wait: h2.h2_policy.PendingSendWait = .none,
    read_wait_io: h2.h2_policy.PendingSendWait = .none,
    allocator: std.mem.Allocator = std.testing.allocator,
    pending_send: std.ArrayList(u8) = .empty,
    pending_send_off: usize = 0,
    pub fn hasPendingSend(_: *@This()) bool {
        return false;
    }
    pub fn hasPendingWork(_: *@This()) bool {
        return false;
    }
    pub fn refreshIdleDeadline(_: *@This()) void {}
};
const Loop = struct { connections_index: ConnectionIndex };
const Io = h2.h2_connection_io.Handler(struct {
    pub fn closeConnection(loop: *Loop, conn: *Conn, _: anytype, _: []const u8) void {
        _ = loop.connections_index.remove(conn);
        std.testing.allocator.destroy(conn);
    }
    pub fn flushSendNonBlocking(_: anytype, _: anytype, _: anytype, _: anytype, wait: *h2.h2_policy.PendingSendWait, _: anytype) !void {
        wait.* = .none;
    }
});

test "HTTP2 buffered reader stops after EOF destroys the connection" {
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .connections_index = ConnectionIndex.initShared(storage) };
    const conn = try std.testing.allocator.create(Conn);
    conn.* = .{};
    loop.connections_index.add(conn) catch |err| {
        std.testing.allocator.destroy(conn);
        return err;
    };
    defer if (loop.connections_index.remove(conn)) std.testing.allocator.destroy(conn);
    try Io.driveBufferedPlaintext(&loop, conn);
    try std.testing.expectEqual(@as(usize, 0), storage.used);
}

test "HTTP2 readable notification consumes separate records before returning to wait" {
    const nghttp2 = wizdns.platform.bindings.http2;
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    var conn: Conn = .{};
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_server_new2(&conn.session, callbacks, null, null));
    defer nghttp2.nghttp2_session_del(conn.session);
    var invalid: Conn = .{};
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_server_new2(&invalid.session, callbacks, null, null));
    defer nghttp2.nghttp2_session_del(invalid.session);
    invalid.tls_session.records = &.{ "PRI * HTTP/", "1.1\r\n\r\nSM\r\n\r\n" };

    const settings = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 0 };
    conn.tls_session.records = &.{ "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &settings };
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .connections_index = ConnectionIndex.initShared(storage) };
    try std.testing.expectError(error.Http2RecvFailed, Io.driveReadable(&loop, &invalid));
    try Io.driveReadable(&loop, &conn);
    var output: ?[*]const u8 = null;
    const n = nghttp2.nghttp2_session_mem_send2(conn.session, &output);
    try std.testing.expectEqual(@as(isize, 9), n);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 4, 1, 0, 0, 0, 0 }, output.?[0..9]);
}

test "HTTP2 readable notification resumes a TLS write even without application data" {
    var conn: Conn = .{ .pending_send_wait = .read };
    conn.tls_session.records = &.{};
    var loop: Loop = .{ .connections_index = undefined };
    try Io.driveReadable(&loop, &conn);
    try std.testing.expectEqual(.none, conn.pending_send_wait);
    try std.testing.expectEqual(.read, conn.read_wait_io);
}

test "HTTP2 readable notification closes a peer-closed connection after flushing a read-blocked write" {
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .connections_index = ConnectionIndex.initShared(storage) };
    const conn = try std.testing.allocator.create(Conn);
    conn.* = .{ .peer_closed = true, .pending_send_wait = .read };
    conn.tls_session.records = &.{};
    loop.connections_index.add(conn) catch |err| {
        std.testing.allocator.destroy(conn);
        return err;
    };
    defer if (loop.connections_index.remove(conn)) std.testing.allocator.destroy(conn);
    try Io.driveReadable(&loop, conn);
    try std.testing.expectEqual(@as(usize, 0), storage.used);
}
