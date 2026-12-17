// HTTP2 owner turns yield on continuous input and resume without a new socket edge.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const nghttp2 = wizdns.platform.bindings.http2;
const Wait = clients.doh2_stream.PendingIoWait;

const Tls = struct {
    reads: usize = 0,
    writes: usize = 0,
    read_wait: Wait = .none,
    write_wait: Wait = .none,

    pub fn hasPendingPlaintext(self: *@This()) bool {
        return self.read_wait == .none;
    }
    pub fn read(self: *@This(), out: []u8) !usize {
        self.reads += 1;
        std.debug.assert(self.reads < 256);
        if (self.read_wait == .read) return error.WouldBlockRead;
        if (self.read_wait == .write) return error.WouldBlockWrite;
        const settings = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 0 };
        @memcpy(out[0..settings.len], &settings);
        return settings.len;
    }
    pub fn write(self: *@This(), bytes: []const u8) !usize {
        self.writes += 1;
        if (self.write_wait == .read) return error.WouldBlockRead;
        if (self.write_wait == .write) return error.WouldBlockWrite;
        return bytes.len;
    }
};
const Client = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    session: ?*nghttp2.nghttp2_session = null,
    callback_error: ?anyerror = null,
    tls_session: ?Tls = .{},
    io_continuation: bool = false,
    io_turn_remaining: usize = 0,
    pending_send: std.ArrayList(u8) = .empty,
    pending_send_off: usize = 0,
    pending_io_wait: Wait = .none,
    pending_write_wait: Wait = .none,
    last_used_ns: u64 = 0,
};
const Io = clients.doh2_io.Handler(Client);

test "H2 sustained input yields and resumes until TLS actually blocks" {
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    var client: Client = .{};
    defer client.pending_send.deinit(client.allocator);
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_client_new2(&client.session, callbacks, null, null));
    defer nghttp2.nghttp2_session_del(client.session);
    try Io.driveConnectionOnce(&client, true, false);
    const first_reads = client.tls_session.?.reads;
    try std.testing.expect(first_reads > 0 and first_reads <= 32);
    try std.testing.expect(client.io_continuation);
    try Io.driveConnectionOnce(&client, false, false);
    try std.testing.expect(client.tls_session.?.reads > first_reads);
    try std.testing.expect(client.io_continuation);
    for ([_]Wait{ .read, .write }) |wait| {
        client.tls_session.?.read_wait = wait;
        try Io.driveConnectionOnce(&client, true, true);
        try std.testing.expectEqual(wait, client.pending_io_wait);
        try std.testing.expect(!client.io_continuation);
    }
}

test "H2 owner I/O returns the callback cause across native failure" {
    const Callback = struct {
        fn receive(_: ?*nghttp2.nghttp2_session, _: ?*const anyopaque, user_data: ?*anyopaque) callconv(.c) c_int {
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            client.callback_error = error.OutOfMemory;
            return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    };
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    nghttp2.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, Callback.receive);
    var client: Client = .{};
    defer client.pending_send.deinit(client.allocator);
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_client_new2(&client.session, callbacks, &client, null));
    defer nghttp2.nghttp2_session_del(client.session);
    try std.testing.expectError(error.OutOfMemory, Io.driveConnectionOnce(&client, true, false));
}
