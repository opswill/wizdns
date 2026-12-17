// DoQ peer reset must discard transport references before releasing stream state.

const std = @import("std");
const wizdns = @import("wizdns");
const doq = wizdns.internals.ingress.doq;

const Operation = struct {
    canceled: bool = false,
    pub fn cancel(self: *@This()) void {
        self.canceled = true;
    }
};

const Stream = struct {
    processing: bool = false,
    close_pending: bool = false,
    operation: Operation = .{},
};

const Connection = struct {
    streams: std.AutoHashMap(i64, *Stream),
    write_discarded: bool = false,
    removed_before_discard: bool = false,
    fail_shutdown: bool = false,
    flushes: usize = 0,

    pub fn dropStream(self: *@This(), _: i64) !void {
        if (self.fail_shutdown) return error.OutOfMemory;
        self.write_discarded = true;
    }
    pub fn removeStream(self: *@This(), id: i64) void {
        self.removed_before_discard = !self.write_discarded;
        _ = self.streams.remove(id);
    }
    pub fn requestFlush(self: *@This()) void {
        self.flushes += 1;
    }
};

test "ingress.doq: peer reset discards writes before freeing completed stream" {
    var conn = Connection{ .streams = .init(std.testing.allocator) };
    defer conn.streams.deinit();
    var stream: Stream = .{};
    try conn.streams.put(0, &stream);
    const result = doq.callback_handlers.Handlers(Connection).quicStreamResetCallback(null, 0, 0, 0, &conn, null);
    try std.testing.expectEqual(@as(c_int, 0), result);
    try std.testing.expect(conn.write_discarded);
    try std.testing.expect(!conn.removed_before_discard);
    try std.testing.expectEqual(@as(usize, 0), conn.streams.count());
}

test "ingress.doq: peer reset retains pending query until completion" {
    var conn = Connection{ .streams = .init(std.testing.allocator) };
    defer conn.streams.deinit();
    var stream: Stream = .{ .processing = true };
    try conn.streams.put(0, &stream);
    try std.testing.expectEqual(@as(c_int, 0), doq.callback_handlers.Handlers(Connection).quicStreamResetCallback(null, 0, 0, 0, &conn, null));
    try std.testing.expect(conn.write_discarded);
    try std.testing.expect(stream.operation.canceled);
    try std.testing.expect(stream.close_pending);
    try std.testing.expectEqual(@as(usize, 1), conn.streams.count());
}

test "ingress.doq: failed reset shutdown retains transport-owned stream" {
    var conn = Connection{ .streams = .init(std.testing.allocator), .fail_shutdown = true };
    defer conn.streams.deinit();
    var stream: Stream = .{};
    try conn.streams.put(0, &stream);
    const result = doq.callback_handlers.Handlers(Connection).quicStreamResetCallback(null, 0, 0, 0, &conn, null);
    try std.testing.expectEqual(wizdns.platform.bindings.quic.c.NGTCP2_ERR_CALLBACK_FAILURE, result);
    try std.testing.expectEqual(@as(usize, 1), conn.streams.count());
    try std.testing.expect(!conn.write_discarded);
    try std.testing.expectEqual(@as(usize, 0), conn.flushes);
}
