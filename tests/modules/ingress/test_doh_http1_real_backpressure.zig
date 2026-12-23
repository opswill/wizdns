// Real HTTP/1 TLS responses preserve wire bytes and buffer identity through write backpressure.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Body = wizdns.runtime.response_body.ResponseBody;
const Pair = @import("../../support/tls/nonblocking_pair.zig").Pair;
const writer = wizdns.internals.ingress.doh.h1_response;
const owner = wizdns.runtime.owner_loop;
const Poll = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);
const Resources = wizdns.internals.ingress.doh.h1_connection_resources.Handler(struct {
    pub const ResponseBody = Body;
    pub const formatConnectionHeaderValue = wizdns.internals.ingress.doh.h1_state.formatConnectionHeaderValue;
});
const Conn = struct {
    tls_session: *@TypeOf(@as(Pair, undefined).server),
    allocator: std.mem.Allocator = std.testing.allocator,
    response_bytes: std.ArrayList(u8) = .empty,
    response_offset: usize = 0,
    response_body_len: usize = 0,
    request_keep_alive: bool = false,
};

// A real owner may resume through a different call stack after a TLS WANT_WRITE.
fn resumeWrite(conn: *Conn) !void {
    return @call(.never_inline, writer.writeResponseNonBlocking, .{conn});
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
            try std.testing.expect(event.result == .closed);
            try std.testing.expect(!closed);
            closed = true;
        }
    }
    try loop.releaseObject(object);
    try std.testing.expectEqual(@as(usize, 0), loop.watch_count);
    try std.testing.expectEqual(@as(usize, 0), loop.retiring_count);
}

test "HTTP1 real TLS small and large responses resume across stacks or close under backpressure" {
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
                defer retire(&loop, object, watch) catch @panic("HTTP1 watch retirement failed");
                var conn: Conn = .{ .tls_session = &pair.server };
                defer {
                    pair.server.deinit();
                    conn.response_bytes.deinit(conn.allocator);
                }
                var expected: std.ArrayList(u8) = .empty;
                defer expected.deinit(std.testing.allocator);
                var sequence: usize = 0;
                while (true) : (sequence += 1) {
                    const bytes = try std.testing.allocator.alloc(u8, body_len);
                    for (bytes, 0..) |*byte, index| byte.* = @intCast((sequence + index) % 251);
                    var body = Body.allocatorOwned(std.testing.allocator, bytes);
                    defer body.deinit();
                    try Resources.prepareResponseBody(&conn, 200, "OK", "application/dns-message", true, &body);
                    try std.testing.expectEqual(@as(usize, 0), body.slice().len);
                    try expected.appendSlice(std.testing.allocator, conn.response_bytes.items);
                    if (expected.items.len > 16 * 1024 * 1024) return error.SendDidNotBlock;
                    @call(.never_inline, writer.writeResponseNonBlocking, .{&conn}) catch |err| switch (err) {
                        error.WouldBlockWrite => break,
                        else => return err,
                    };
                    try std.testing.expectEqual(conn.response_bytes.items.len, conn.response_offset);
                }
                try loop.setInterest(watch, .{ .write = true });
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

                var completed = false;
                var writable = initial_writable;
                const deadline = compat.time.monotonicNs() + 15 * std.time.ns_per_s;
                var received: usize = 0;
                while (!completed or received < expected.items.len) {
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
                    if (writable and !completed) {
                        writable = false;
                        @call(.never_inline, resumeWrite, .{&conn}) catch |err| switch (err) {
                            error.WouldBlockWrite => continue,
                            else => return err,
                        };
                        completed = true;
                        try loop.setInterest(watch, .{});
                    }
                }
                try std.testing.expectEqual(conn.response_bytes.items.len, conn.response_offset);
                try std.testing.expectEqual(body_len, conn.response_body_len);
            }
        }
    }
}
