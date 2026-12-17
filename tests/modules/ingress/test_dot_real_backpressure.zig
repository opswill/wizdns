// Real DoT framing retains response ownership until TLS write completion or close.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Body = wizdns.runtime.response_body.ResponseBody;
const Pair = @import("../../support/tls/nonblocking_pair.zig").Pair;
const framing = wizdns.internals.ingress.dns_stream.length_prefixed;
const owner = wizdns.runtime.owner_loop;
const Poll = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);
const Resources = wizdns.internals.ingress.dot_connection_resources.Handler(struct {
    pub const Conn = Connection;
});
const Connection = struct {
    tls_session: *@TypeOf(@as(Pair, undefined).server),
    response_prefix: [2]u8 = undefined,
    response_prefix_off: usize = 0,
    response_body_owner: Body = .empty,
    response_body: []const u8 = &.{},
    response_body_off: usize = 0,
    phase: enum { writing, reading_len } = .reading_len,
    deadline_ns: ?u64 = null,
    current_request_id: [8]u8 = @splat(0),
    closed: std.atomic.Value(bool) = .init(false),
    wait_write: bool = false,
    blocked: bool = false,
    pub const cleanupResponse = Resources.cleanupResponse;
    pub const setReadInterest = Resources.setReadInterest;
    pub const setWriteInterest = Resources.setWriteInterest;
    fn write(self: *@This(), bytes: []const u8) !usize {
        return self.tls_session.write(bytes) catch |err| {
            if (err == error.WouldBlockWrite) self.blocked = true;
            return err;
        };
    }
};
fn Driver(comptime Backend: type) type {
    return struct {
        loop: *owner.OwnerLoop(Backend, void),
        watch: owner.WatchId,
        const Self = @This();
        fn update(self: *Self, conn: *Connection) !void {
            try self.loop.setInterest(self.watch, .{ .read = !conn.wait_write, .write = conn.wait_write });
        }
        fn close(_: *Self, conn: *Connection, _: anytype, _: []const u8) void {
            conn.closed.store(true, .release);
        }
        fn drive(self: *Self, conn: *Connection) !void {
            framing.driveLengthPrefixedWritable(Self, Connection, self, conn, "test.dot", "dot", Connection.write, update, close);
            try std.testing.expect(!conn.closed.load(.acquire));
        }
    };
}
fn retire(loop: anytype, object: owner.ObjectId, watch: owner.WatchId) !void {
    try loop.closeSocket(watch);
    const deadline = compat.time.monotonicNs() + std.time.ns_per_s;
    var closed = false;
    while (!closed) {
        if (compat.time.monotonicNs() >= deadline) return error.RetirementTimeout;
        _ = try loop.wait(10);
        while (loop.nextReady()) |_| {}
        while (try loop.nextWatchEvent(object)) |event| {
            try std.testing.expect(event.result == .closed and !closed);
            closed = true;
        }
    }
    try loop.releaseObject(object);
    try std.testing.expectEqual(@as(usize, 0), loop.watch_count);
    try std.testing.expectEqual(@as(usize, 0), loop.retiring_count);
}
test "DoT real TLS framing resumes or closes blocked responses on native and poll" {
    inline for (.{ compat.events.Backend, Poll }) |Backend| {
        for ([_]usize{ 1024, 32768 }) |body_len| {
            for ([_]bool{ false, true }) |close_blocked| {
                var pair = try Pair.init();
                defer pair.deinit();
                try compat.socket.setSendBufferBytes(pair.server.socket_fd, 4096);
                var loop = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 1, 1);
                defer loop.deinit();
                const object = try loop.createObject();
                const watch = try loop.adoptSocket(object, pair.server.socket_fd);
                _ = pair.takeServerSocket();
                defer retire(&loop, object, watch) catch @panic("DoT watch retirement failed");
                var conn: Connection = .{ .tls_session = &pair.server };
                defer {
                    pair.server.deinit();
                    conn.cleanupResponse();
                }
                var driver: Driver(Backend) = .{ .loop = &loop, .watch = watch };
                var expected: std.ArrayList(u8) = .empty;
                defer expected.deinit(std.testing.allocator);
                var sequence: usize = 0;
                while (!conn.blocked) : (sequence += 1) {
                    const bytes = try std.testing.allocator.alloc(u8, body_len);
                    for (bytes, 0..) |*byte, index| byte.* = @intCast((sequence + index) % 251);
                    var body = Body.allocatorOwned(std.testing.allocator, bytes);
                    defer body.deinit();
                    try framing.beginLengthPrefixedResponseBody(Connection, &conn, &body, compat.time.monotonicNs() + std.time.ns_per_s);
                    try std.testing.expectEqual(@as(usize, 0), body.slice().len);
                    try expected.appendSlice(std.testing.allocator, &conn.response_prefix);
                    try expected.appendSlice(std.testing.allocator, conn.response_body);
                    if (expected.items.len > 16 * 1024 * 1024) return error.SendDidNotBlock;
                    try driver.drive(&conn);
                    if (!conn.blocked) try std.testing.expect(conn.phase == .reading_len and conn.response_body_owner.slice().len == 0);
                }
                try std.testing.expect(conn.phase == .writing and conn.wait_write);
                try std.testing.expectEqual(body_len, conn.response_body_owner.slice().len);
                try loop.setDeadline(object, compat.time.monotonicNs());
                try loop.wake();
                try std.testing.expect(try loop.wait(1000));
                var timer = false;
                while (loop.nextReady()) |ready| timer = timer or ready.reasons.timer;
                try std.testing.expect(timer);
                var initial_writable = false;
                while (try loop.nextWatchEvent(object)) |event| {
                    try std.testing.expect(event.result == .ready);
                    initial_writable = initial_writable or event.result.ready.write;
                }
                if (close_blocked) continue;
                const deadline = compat.time.monotonicNs() + 15 * std.time.ns_per_s;
                var received: usize = 0;
                var writable = initial_writable;
                while (conn.phase == .writing or received < expected.items.len) {
                    if (compat.time.monotonicNs() >= deadline) return error.ResponseTimeout;
                    var buffer: [32768]u8 = undefined;
                    while (true) {
                        const n = pair.client.read(&buffer) catch |err| switch (err) {
                            error.WouldBlockRead, error.WouldBlockWrite => break,
                            else => return err,
                        };
                        try std.testing.expect(n != 0 and received + n <= expected.items.len);
                        try std.testing.expectEqualSlices(u8, expected.items[received..][0..n], buffer[0..n]);
                        received += n;
                    }
                    if (!writable) {
                        _ = try loop.wait(10);
                        while (loop.nextReady()) |_| {}
                        while (try loop.nextWatchEvent(object)) |event| {
                            try std.testing.expect(event.result == .ready);
                            writable = writable or event.result.ready.write;
                        }
                    }
                    if (writable and conn.phase == .writing) {
                        writable = false;
                        try driver.drive(&conn);
                    }
                }
                try std.testing.expect(!conn.wait_write);
                try std.testing.expectEqual(@as(usize, 0), conn.response_body_owner.slice().len);
            }
        }
    }
}
