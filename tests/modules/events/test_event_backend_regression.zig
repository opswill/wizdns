// Native event backend readiness, retirement, failure cleanup and bounded slot reuse.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const events = compat.events;
const fixture = @import("../../support/platform/event_backend.zig");

test "event backend: native wake coalesces without retaining allocation" {
    var backend_state = try fixture.initBackend(events.Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    var output: [2]events.Event = undefined;
    for (0..64) |_| try backend.wake();
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
    try std.testing.expect(output[0] == .wake);
    try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
    try std.testing.expectError(error.EmptyEventBuffer, backend.wait(&.{}, 0));
    try std.testing.expectError(error.InvalidCapacity, fixture.initBackend(events.Backend, std.testing.allocator, 0));
}

test "event backend: readiness retirement and repeated token slot reuse" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var backend_state = try fixture.initBackend(events.Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    var output: [2]events.Event = undefined;
    for (0..8) |generation| {
        const token: u64 = std.math.maxInt(u64) - @as(u64, generation);
        try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = token }, .{ .read = true });
        try std.testing.expectError(error.CapacityExceeded, backend.register(endpoint.send_sock, .{ .slot = 1, .token = 100 }, .{ .read = true }));
        endpoint.trigger();
        const count = try backend.wait(&output, 100);
        try std.testing.expect(count > 0);
        try std.testing.expect(output[0] == .ready);
        try std.testing.expectEqual(token, output[0].ready.token);
        try std.testing.expect(output[0].ready.flags.read);
        try endpoint.drain();
        try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = token }, .{ .terminal = true });
        endpoint.trigger();
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
        try endpoint.drain();
        try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = token }, .{ .read = true });
        try backend.unregister(endpoint.recv_sock, .{ .slot = 0, .token = token });
        try backend.unregister(endpoint.recv_sock, .{ .slot = 0, .token = token });
        var detached = false;
        for (0..8) |_| {
            const n = try backend.wait(&output, 100);
            for (output[0..n]) |event| if (event == .detached) {
                try std.testing.expectEqual(token, event.detached);
                detached = true;
            };
            if (detached) break;
        }
        try std.testing.expect(detached);
    }
}

test "event backend: failed native registration still retires" {
    var backend_state = try fixture.initBackend(events.Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    const invalid = compat.poll.INVALID_FD;
    backend.register(invalid, .{ .slot = 0, .token = 0 }, .{ .read = true }) catch {
        try backend.unregister(invalid, .{ .slot = 0, .token = 0 });
        var output: [1]events.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 0));
        try std.testing.expectEqual(@as(u64, 0), output[0].detached);
        return;
    };
    return error.ExpectedNativeRegistrationFailure;
}

test "event backend: native control hangup is an error rather than a wake" {
    var backend_state = try fixture.initBackend(events.Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    const fd = try fixture.injectHangup(backend, 0);
    defer compat.socket.close(fd);
    var output: [2]events.Event = undefined;
    try std.testing.expectError(error.EventWakeFailed, backend.wait(&output, 100));
}

fn initBackend(allocator: std.mem.Allocator) !void {
    var backend_state = try fixture.initBackend(events.Backend, allocator, 2);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.wake();
    var output: [1]events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
    try std.testing.expect(output[0] == .wake);
}

test "event backend: every initialization allocation failure rolls back" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initBackend, .{});
}

test "event backend: invalid native keys fault owner instead of dispatching unregistered slots" {
    try fixture.requireNativeFaults();
    const owner = @import("wizdns").runtime.owner_loop;
    for ([_]usize{ 1, 2, std.math.maxInt(usize) }) |key| {
        var loop = try owner.OwnerLoop(events.Backend, void).init(std.testing.allocator, 1, 1);
        defer loop.deinit();
        const object = try loop.createObject();
        defer loop.releaseObject(object) catch unreachable;
        try loop.schedule(object, .{ .work = true });
        const corrupted = try fixture.injectHangup(&loop.backend, key);
        defer compat.socket.close(corrupted);
        try std.testing.expectError(if (key == 1) error.UnknownRegistration else error.InvalidEventKey, loop.wait(100));
        try std.testing.expect(loop.nextReady() == null);
        try std.testing.expectError(error.OwnerFaulted, loop.nextWatchEvent(object));
        try std.testing.expectError(error.OwnerFaulted, loop.createObject());
        try std.testing.expectError(error.OwnerFaulted, loop.wait(0));
    }
}

test "event backend: fully disabled HUP registrations leave native wait and resume safely" {
    const PollBackend = events.EventBackend(@import("wizdns").internals.platform.events_poll.Native);
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        var backend_state = try fixture.initBackend(Backend, std.testing.allocator, 1);
        defer backend_state.deinit();
        const backend = &backend_state.backend;
        const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
        defer compat.socket.close(pair.local);
        compat.socket.close(pair.peer);
        try backend.register(pair.local, .{ .slot = 0, .token = 73 }, .{});
        var output: [2]events.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expect(output[0].ready.flags.terminal);
        for (0..3) |_| {
            try backend.modify(pair.local, .{ .slot = 0, .token = 73 }, .{ .terminal = false });
            // The public layer masks HUP; inspect the native boundary to detect empty-wait spinning.
            try fixture.expectDisabled(&backend.native);
            try backend.wake();
            try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
            try std.testing.expect(output[0] == .wake);
            try backend.modify(pair.local, .{ .slot = 0, .token = 73 }, .{});
            try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
            try std.testing.expectEqual(@as(u64, 73), output[0].ready.token);
            try std.testing.expect(output[0].ready.flags.terminal);
        }
        try backend.modify(pair.local, .{ .slot = 0, .token = 73 }, .{ .terminal = false });
        try backend.unregister(pair.local, .{ .slot = 0, .token = 73 });
        try fixture.expectDetached(backend, 73);
        try backend.register(pair.local, .{ .slot = 0, .token = 74 }, .{ .terminal = false });
        try backend.modify(pair.local, .{ .slot = 0, .token = 74 }, .{});
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expectEqual(@as(u64, 74), output[0].ready.token);
        try backend.unregister(pair.local, .{ .slot = 0, .token = 74 });
        try fixture.expectDetached(backend, 74);
    }
}

test "event backend: read and write remain level-triggered while terminal-only stays quiet on unread data" {
    const PollBackend = events.EventBackend(@import("wizdns").internals.platform.events_poll.Native);
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        var backend_state = try fixture.initBackend(Backend, std.testing.allocator, 1);
        defer backend_state.deinit();
        const backend = &backend_state.backend;
        const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
        defer compat.socket.close(pair.local);
        defer compat.socket.close(pair.peer);
        const payload = "level-triggered-read";
        try std.testing.expectEqual(payload.len, try compat.net.send(pair.peer, payload, 0));
        try backend.register(pair.local, .{ .slot = 0, .token = 81 }, .{ .read = true });
        var output: [2]events.Event = undefined;
        // Consecutive waits without draining must keep reporting read readiness across every backend.
        for (0..2) |_| {
            try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
            try std.testing.expectEqual(@as(u64, 81), output[0].ready.token);
            try std.testing.expect(output[0].ready.flags.read);
        }
        // Switching to terminal-only with unread data must not spin, and switching back to read must resume.
        try backend.modify(pair.local, .{ .slot = 0, .token = 81 }, .{ .terminal = true });
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
        try backend.modify(pair.local, .{ .slot = 0, .token = 81 }, .{ .read = true });
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expectEqual(@as(u64, 81), output[0].ready.token);
        try std.testing.expect(output[0].ready.flags.read);
        // Writable readiness also remains level-triggered across consecutive waits.
        try backend.modify(pair.local, .{ .slot = 0, .token = 81 }, .{ .write = true, .terminal = false });
        for (0..2) |_| {
            try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
            try std.testing.expectEqual(@as(u64, 81), output[0].ready.token);
            try std.testing.expect(output[0].ready.flags.write);
        }
        try backend.unregister(pair.local, .{ .slot = 0, .token = 81 });
        try fixture.expectDetached(backend, 81);
    }
}
