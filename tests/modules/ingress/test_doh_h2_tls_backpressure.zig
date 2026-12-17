// Real H2 TLS pending output survives write backpressure without replacing borrowed storage.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Pair = @import("../../support/tls/nonblocking_pair.zig").Pair;
const send = wizdns.internals.ingress.doh.h2_send;
const Wait = wizdns.internals.ingress.doh.h2_policy.PendingSendWait;
const owner = wizdns.runtime.owner_loop;
const Poll = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);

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

test "H2 pending TLS output resumes exactly or retires while blocked on native and poll" {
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
                defer retire(&loop, object, watch) catch @panic("H2 watch retirement failed");
                var pending: std.ArrayList(u8) = .empty;
                var offset: usize = 0;
                var wait: Wait = .none;
                defer {
                    pair.server.deinit();
                    pending.deinit(std.testing.allocator);
                }
                var expected: std.ArrayList(u8) = .empty;
                defer expected.deinit(std.testing.allocator);
                var sequence: usize = 0;
                while (true) : (sequence += 1) {
                    try pending.resize(std.testing.allocator, body_len);
                    for (pending.items, 0..) |*byte, index| byte.* = @intCast((sequence + index) % 251);
                    try expected.appendSlice(std.testing.allocator, pending.items);
                    if (expected.items.len > 16 * 1024 * 1024) return error.SendDidNotBlock;
                    try send.flushPendingCiphertext(&pair.server, &pending, &offset, &wait);
                    if (wait == .write) break;
                    try std.testing.expect(wait == .none and pending.items.len == 0 and offset == 0);
                }
                try loop.setInterest(watch, .{ .write = true });
                try loop.setDeadline(object, compat.time.monotonicNs());
                try loop.wake();
                try std.testing.expect(try loop.wait(1000));
                var timer = false;
                while (loop.nextReady()) |ready| timer = timer or ready.reasons.timer;
                try std.testing.expect(timer);
                // A TLS WANT_WRITE can leave the socket writable at the deadline
                // turn; preserve that readiness instead of waiting for a new edge.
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
                        try send.flushPendingCiphertext(&pair.server, &pending, &offset, &wait);
                        completed = wait == .none;
                        if (completed) try loop.setInterest(watch, .{});
                    }
                }
                try std.testing.expectEqual(@as(usize, 0), pending.items.len);
                try std.testing.expectEqual(@as(usize, 0), offset);
            }
        }
    }
}
