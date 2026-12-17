// Real TCP send saturation preserves wake/deadline progress and native/poll retirement.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const events = compat.events;
const owner = wizdns.runtime.owner_loop;
const TcpPair = @import("../../support/core/tcp_pair.zig").TcpPair;
const PollBackend = events.EventBackend(wizdns.internals.platform.events_poll.Native);

test "owner: native and poll saturated TCP writes resume or close without losing control progress" {
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        for ([_]bool{ false, true }) |close_blocked| {
            const pair = try TcpPair.init();
            defer compat.socket.close(pair.peer);
            var local_owned = true;
            defer if (local_owned) compat.socket.close(pair.local);
            try compat.socket.setSendBufferBytes(pair.local, 4096);
            var loop = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 1, 1);
            defer loop.deinit();
            const object = try loop.createObject();
            const watch = try loop.adoptSocket(object, pair.local);
            local_owned = false;
            const payload: [16384]u8 = @splat(0x5a);
            var sent: usize = 0;
            while (true) {
                const n = compat.net.send(pair.local, &payload, 0) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => return err,
                };
                try std.testing.expect(n != 0);
                sent += n;
                if (sent > 16 * 1024 * 1024) return error.SendBufferDidNotSaturate;
            }
            try std.testing.expect(sent != 0);
            try loop.setInterest(watch, .{ .write = true });
            _ = loop.nextReady();
            try loop.setDeadline(object, compat.time.monotonicNs());
            try loop.wake();
            try std.testing.expect(try loop.wait(1000));
            var timed = false;
            while (loop.nextReady()) |ready| timed = timed or ready.reasons.timer;
            try std.testing.expect(timed);
            var initial_writable = false;
            while (try loop.nextWatchEvent(object)) |event| {
                try std.testing.expect(event.result == .ready);
                initial_writable = initial_writable or event.result.ready.write;
            }

            if (!close_blocked) {
                var received: usize = 0;
                var writable = initial_writable;
                var saw_write = initial_writable;
                var tail_sent = false;
                const deadline = compat.time.monotonicNs() + 5 * std.time.ns_per_s;
                while (received < sent or !tail_sent) {
                    if (compat.time.monotonicNs() >= deadline) return error.WriteResumeTimeout;
                    var buffer: [32768]u8 = undefined;
                    while (true) {
                        const n = compat.net.recv(pair.peer, &buffer, 0) catch |err| switch (err) {
                            error.WouldBlock => break,
                            else => return err,
                        };
                        try std.testing.expect(n != 0);
                        for (buffer[0..n]) |byte| try std.testing.expectEqual(@as(u8, 0x5a), byte);
                        received += n;
                    }
                    if (!writable) {
                        _ = try loop.wait(10);
                        while (loop.nextReady()) |_| {}
                        while (try loop.nextWatchEvent(object)) |event| {
                            try std.testing.expect(event.result == .ready);
                            writable = writable or event.result.ready.write;
                        }
                        saw_write = saw_write or writable;
                    }
                    if (writable and !tail_sent) {
                        writable = false;
                        const n = compat.net.send(pair.local, payload[0..1], 0) catch |err| switch (err) {
                            error.WouldBlock => continue,
                            else => return err,
                        };
                        try std.testing.expectEqual(@as(usize, 1), n);
                        sent += n;
                        tail_sent = true;
                        try loop.setInterest(watch, .{});
                    }
                }
                try std.testing.expect(saw_write);
                try std.testing.expectEqual(sent, received);
            }
            try loop.closeSocket(watch);
            var closed = false;
            for (0..16) |_| {
                _ = try loop.wait(100);
                while (loop.nextReady()) |_| {}
                while (try loop.nextWatchEvent(object)) |event| {
                    try std.testing.expect(event.result == .closed);
                    try std.testing.expect(!closed);
                    closed = true;
                }
                if (closed) break;
            }
            try std.testing.expect(closed);
            try loop.releaseObject(object);
            try std.testing.expectEqual(@as(usize, 0), loop.watch_count);
            try std.testing.expectEqual(@as(usize, 0), loop.retiring_count);
        }
    }
}
