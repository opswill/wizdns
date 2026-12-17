// HTTP/1 response encoding retains immutable wire bytes across TLS retries and allocation failure.
const std = @import("std");
const wizdns = @import("wizdns");
const Body = wizdns.runtime.response_body.ResponseBody;
const writer = wizdns.internals.ingress.doh.h1_response_writer;
const Resources = wizdns.internals.ingress.doh.h1_connection_resources.Handler(struct {
    pub const ResponseBody = Body;
    pub const formatConnectionHeaderValue = wizdns.internals.ingress.doh.h1_state.formatConnectionHeaderValue;
});

const Session = struct {
    expected: []const u8 = &.{},
    pending: ?[]const u8 = null,
    received: usize = 0,
    block_next: bool = false,
    writes: usize = 0,

    pub fn write(self: *@This(), bytes: []const u8) !usize {
        self.writes += 1;
        try std.testing.expectEqualSlices(u8, self.expected[self.received..], bytes);
        if (self.pending) |pending| {
            try std.testing.expectEqual(@intFromPtr(pending.ptr), @intFromPtr(bytes.ptr));
            try std.testing.expectEqual(pending.len, bytes.len);
            self.pending = null;
        }
        if (self.block_next) {
            self.block_next = false;
            self.pending = bytes;
            return error.WouldBlockWrite;
        }
        self.received += bytes.len;
        return bytes.len;
    }
};
const Conn = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    tls_session: Session = .{},
    response_bytes: std.ArrayList(u8) = .empty,
    response_offset: usize = 0,
    response_body_len: usize = 0,
    request_keep_alive: bool = false,
};

test "HTTP1 encodes all body sizes together and preserves the TLS retry buffer" {
    var conn: Conn = .{};
    defer conn.response_bytes.deinit(conn.allocator);
    for ([_]usize{ 0, 64, 4096, 65535, 17 }) |body_len| {
        const payload = try std.testing.allocator.alloc(u8, body_len);
        @memset(payload, 0x5a);
        var body = Body.allocatorOwned(std.testing.allocator, payload);
        defer body.deinit();
        const header = try std.testing.allocator.print("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{body_len});
        defer std.testing.allocator.free(header);
        const expected = try std.mem.concat(std.testing.allocator, u8, &.{ header, payload });
        defer std.testing.allocator.free(expected);
        try Resources.prepareResponseBody(&conn, 200, "OK", "application/dns-message", false, &body);
        try std.testing.expectEqual(@as(usize, 0), body.slice().len);
        try std.testing.expectEqualSlices(u8, expected, conn.response_bytes.items);
        conn.tls_session = .{ .expected = expected, .block_next = true };
        try std.testing.expectError(error.WouldBlockWrite, writer.writeResponseNonBlocking(&conn));
        try std.testing.expectEqual(@as(usize, 0), conn.response_offset);
        try std.testing.expect(try writer.writeResponseNonBlocking(&conn));
        try std.testing.expectEqual(@as(usize, 2), conn.tls_session.writes);
        try std.testing.expectEqual(expected.len, conn.tls_session.received);
        Resources.cleanupResponseBody(&conn);
        try std.testing.expectEqual(@as(usize, 0), conn.response_bytes.items.len);
    }
}

test "HTTP1 response allocation failure consumes the body without publishing partial bytes" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var conn: Conn = .{ .allocator = failing.allocator() };
    defer conn.response_bytes.deinit(conn.allocator);
    var body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "failure"));
    defer body.deinit();
    try std.testing.expectError(error.OutOfMemory, Resources.prepareResponseBody(&conn, 200, "OK", "application/dns-message", false, &body));
    try std.testing.expectEqual(@as(usize, 0), body.slice().len);
    try std.testing.expectEqual(@as(usize, 0), conn.response_bytes.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.response_offset);
}
