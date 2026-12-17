// HTTP/2 test client framing and bounded response observations for real listener cases.
const std = @import("std");
const h2 = @import("wizdns").platform.bindings.http2;
const runtime = @import("dns_client_runtime.zig");
const Connection = @import("tls_connection.zig").Connection;

pub fn Observations(comptime count: usize) type {
    return struct {
        first_stream_id: i32 = 1,
        ping_acks: usize = 0,
        headers: [count]bool = @splat(false),
        statuses: [count]u16 = @splat(0),
        bodies: [count][65535]u8 = undefined,
        lengths: [count]usize = @splat(0),
        closes: [count]usize = @splat(0),
        codes: [count]u32 = @splat(0),
        fn index(self: *const @This(), id: i32) ?usize {
            if (id < self.first_stream_id) return null;
            const offset = id - self.first_stream_id;
            return if (@mod(offset, 2) == 0 and offset < count * 2) @intCast(@divTrunc(offset, 2)) else null;
        }
        pub fn frame(_: ?*h2.nghttp2_session, raw: ?*const anyopaque, ctx: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const hd: *const h2.nghttp2_frame_hd = @ptrCast(@alignCast(raw.?));
            if (hd.type == 6 and hd.flags & 1 != 0) self.ping_acks += 1;
            if (hd.type == 1) {
                const i = self.index(hd.stream_id) orelse return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
                self.headers[i] = true;
            }
            return 0;
        }
        pub fn data(_: ?*h2.nghttp2_session, _: u8, id: i32, bytes: [*]const u8, len: usize, ctx: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const i = self.index(id) orelse return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
            if (len > self.bodies[i].len - self.lengths[i]) return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
            @memcpy(self.bodies[i][self.lengths[i]..][0..len], bytes[0..len]);
            self.lengths[i] += len;
            return 0;
        }
        pub fn header(_: ?*h2.nghttp2_session, raw: ?*const anyopaque, name: [*]const u8, name_len: usize, value: [*]const u8, value_len: usize, _: u8, ctx: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const hd: *const h2.nghttp2_frame_hd = @ptrCast(@alignCast(raw.?));
            const i = self.index(hd.stream_id) orelse return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
            if (std.mem.eql(u8, name[0..name_len], ":status")) {
                if (self.statuses[i] != 0) return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
                self.statuses[i] = std.fmt.parseInt(u16, value[0..value_len], 10) catch return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            return 0;
        }
        pub fn close(_: ?*h2.nghttp2_session, id: i32, code: u32, ctx: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const i = self.index(id) orelse return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
            self.closes[i] += 1;
            self.codes[i] = code;
            return 0;
        }
    };
}
fn nv(name: []const u8, value: []const u8) h2.nghttp2_nv {
    return .{ .name = @constCast(name.ptr), .value = @constCast(value.ptr), .namelen = name.len, .valuelen = value.len, .flags = 0 };
}
pub fn flush(conn: *Connection, session: ?*h2.nghttp2_session) !void {
    while (true) {
        var bytes: ?[*]const u8 = null;
        const n = h2.nghttp2_session_mem_send2(session, &bytes);
        if (n < 0) return error.H2SendFailed;
        if (n == 0) return;
        try conn.send(bytes.?[0..@intCast(n)]);
    }
}
pub fn read(conn: *Connection, session: ?*h2.nghttp2_session, deadline: u64) !void {
    var buffer: [16384]u8 = undefined;
    while (true) {
        if (runtime.time.monotonicNs() >= deadline) return error.ResponseTimeout;
        const n = conn.session.read(&buffer) catch |err| switch (err) {
            error.WouldBlockRead => {
                try runtime.net.waitSocketUntil(conn.session.socket_fd, @intCast(runtime.poll.POLL.IN), deadline);
                continue;
            },
            error.WouldBlockWrite => {
                try runtime.net.waitSocketUntil(conn.session.socket_fd, @intCast(runtime.poll.POLL.OUT), deadline);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        try std.testing.expectEqual(@as(isize, @intCast(n)), h2.nghttp2_session_mem_recv2(session, &buffer, n));
        try flush(conn, session);
        return;
    }
}
pub fn window(session: ?*h2.nghttp2_session, size: u32) !void {
    const entries = [_]h2.nghttp2_settings_entry{.{ .settings_id = 4, .value = size }};
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_settings(session, 0, &entries, entries.len));
}
pub fn request(conn: *Connection, session: ?*h2.nghttp2_session, id: u16, stream: i32, qname: []const u8, qtype: u16) !void {
    const packet = try runtime.buildDnsQuery(std.testing.allocator, id, qname, qtype);
    defer std.testing.allocator.free(packet);
    var encoded: [512]u8 = undefined;
    const query = std.base64.url_safe_no_pad.Encoder.encode(&encoded, packet);
    const path = try std.testing.allocator.print("/dns-query?dns={s}", .{query});
    defer std.testing.allocator.free(path);
    const headers = [_]h2.nghttp2_nv{ nv(":method", "GET"), nv(":scheme", "https"), nv(":authority", "localhost"), nv(":path", path) };
    try std.testing.expectEqual(stream, h2.nghttp2_submit_request2(session, null, &headers, headers.len, null, null));
    try flush(conn, session);
}
