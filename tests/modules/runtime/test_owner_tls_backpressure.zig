// Real TLS write saturation preserves buffers, owner control progress and acknowledged close.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const tls = wizdns.internals.transport.tls.context;
const events = compat.events;
const owner = wizdns.runtime.owner_loop;
const TcpPair = @import("../../support/core/tcp_pair.zig").TcpPair;
const tmpdir = @import("../../support/core/tmpdir.zig");
const tls_pair = @import("../../support/tls/nonblocking_pair.zig");
const PollBackend = events.EventBackend(wizdns.internals.platform.events_poll.Native);

test "owner: native and poll TLS WANT_WRITE resumes exact plaintext or retires while blocked" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "server.crt", @embedFile("../../fixtures/tls/server.crt"));
    try tmpdir.writeFile(tmp.dir(), "server.key", @embedFile("../../fixtures/tls/server.key"));
    const cert = try tmp.pathAlloc(std.testing.allocator, "server.crt");
    defer std.testing.allocator.free(cert);
    const key = try tmp.pathAlloc(std.testing.allocator, "server.key");
    defer std.testing.allocator.free(key);
    var server_context = try tls.TLSContext.init(std.testing.allocator, .{ .cert_file = cert, .key_file = key }, true);
    defer server_context.deinit();
    var client_context = try tls.TLSContext.init(std.testing.allocator, .{ .insecure_skip_verify = true }, false);
    defer client_context.deinit();
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        for ([_]bool{ false, true }) |close_blocked| {
            const pair = try TcpPair.init();
            defer compat.socket.close(pair.peer);
            var local_owned = true;
            defer if (local_owned) compat.socket.close(pair.local);
            var server = try tls.TLSSession.init(&server_context, pair.local, null);
            defer server.deinit();
            var client = try tls.TLSSession.init(&client_context, pair.peer, null);
            defer client.deinit();
            _ = try tls_pair.handshake(&client, &server);
            try compat.socket.setSendBufferBytes(pair.local, 4096);
            var loop = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 1, 1);
            defer loop.deinit();
            const object = try loop.createObject();
            const watch = try loop.adoptSocket(object, pair.local);
            local_owned = false;
            var watch_closed = false;
            var object_released = false;
            // Keep error paths from tripping the loop's deinit assertions and
            // hiding the original failure.
            defer if (!object_released) {
                if (!watch_closed) loop.closeSocket(watch) catch {};
                var tries: usize = 0;
                while (tries < 16) : (tries += 1) {
                    _ = loop.wait(100) catch break;
                    while (loop.nextReady()) |_| {}
                    var got_closed = false;
                    while (loop.nextWatchEvent(object) catch null) |event| {
                        if (event.result == .closed) got_closed = true;
                    }
                    if (got_closed) break;
                }
                loop.releaseObject(object) catch {};
            };
            var payload: [16384]u8 = undefined;
            var sent: usize = 0;
            while (true) {
                for (&payload, 0..) |*byte, index| byte.* = @intCast((sent + index) % 251);
                const n = server.write(&payload) catch |err| switch (err) {
                    error.WouldBlockWrite => break,
                    else => return err,
                };
                try std.testing.expectEqual(payload.len, n);
                sent += n;
                if (sent > 16 * 1024 * 1024) return error.TlsBufferDidNotSaturate;
            }
            // The failed SSL_write owns this exact buffer until the same write succeeds or TLS is destroyed.
            const target = sent + payload.len;
            try loop.setInterest(watch, .{ .write = true });
            _ = loop.nextReady();
            try loop.setDeadline(object, compat.time.monotonicNs());
            try loop.wake();
            try std.testing.expect(try loop.wait(1000));
            var timed = false;
            while (loop.nextReady()) |ready| timed = timed or ready.reasons.timer;
            try std.testing.expect(timed);
            // A TLS WANT_WRITE can leave the socket writable at the deadline
            // turn; preserve that readiness instead of waiting for a new edge.
            var initial_writable = false;
            while (try loop.nextWatchEvent(object)) |event| {
                try std.testing.expect(event.result == .ready);
                initial_writable = initial_writable or event.result.ready.write;
            }
            if (!close_blocked) {
                const deadline = compat.time.monotonicNs() + 15 * std.time.ns_per_s;
                var received: usize = 0;
                var completed = false;
                var writable = initial_writable;
                while (received < target or !completed) {
                    if (compat.time.monotonicNs() >= deadline) return error.TlsResumeTimeout;
                    var buffer: [32768]u8 = undefined;
                    while (true) {
                        const n = client.read(&buffer) catch |err| switch (err) {
                            error.WouldBlockRead, error.WouldBlockWrite => break,
                            else => return err,
                        };
                        try std.testing.expect(n != 0);
                        for (buffer[0..n], 0..) |byte, index| try std.testing.expectEqual(@as(u8, @intCast((received + index) % 251)), byte);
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
                        const n = server.write(&payload) catch |err| switch (err) {
                            error.WouldBlockWrite => continue,
                            else => return err,
                        };
                        try std.testing.expectEqual(payload.len, n);
                        sent += n;
                        completed = true;
                        try loop.setInterest(watch, .{});
                    }
                }
                try std.testing.expectEqual(target, sent);
                try std.testing.expectEqual(sent, received);
            }
            // Native watches retain only socket identity, never the TLS session or write buffer.
            server.deinit();
            try loop.closeSocket(watch);
            watch_closed = true;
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
            object_released = true;
            try std.testing.expectEqual(@as(usize, 0), loop.watch_count);
            try std.testing.expectEqual(@as(usize, 0), loop.retiring_count);
        }
    }
}
