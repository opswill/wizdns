// Native event batches stay independent of registration capacity and drain readiness, wake and retirement without loss.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const owner = wizdns.runtime.owner_loop;
const PollBackend = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);
const count = compat.events.MAX_BATCH_EVENTS + 1;

fn retire(loop: anytype, watches: []const owner.WatchId, live: []bool) !usize {
    for (watches, live) |watch, active| if (active) try loop.closeSocket(watch);
    var turns: usize = 0;
    while (loop.watch_count != 0) {
        _ = try loop.wait(100);
        turns += 1;
        while (loop.nextReady()) |ready| {
            var closed = false;
            while (try loop.nextWatchEvent(ready.id)) |event| {
                if (event.result == .closed) {
                    live[event.id.slot] = false;
                    closed = true;
                }
            }
            if (closed) try loop.releaseObject(ready.id);
        }
    }
    return turns;
}

fn run(comptime Backend: type) !void {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var loop = try owner.OwnerLoop(Backend, void).init(failing.allocator(), count, count);
    var watches: [count]owner.WatchId = undefined;
    var peers: [count]compat.socket.socket_t = undefined;
    var live: [count]bool = @splat(false);
    var initialized: usize = 0;
    defer {
        _ = retire(&loop, watches[0..initialized], live[0..initialized]) catch |err| std.debug.panic("event cleanup failed: {s}", .{@errorName(err)});
        for (peers[0..initialized]) |peer| compat.socket.close(peer);
        loop.deinit();
    }
    try std.testing.expectEqual(compat.events.MAX_BATCH_EVENTS, loop.batch.len);
    try std.testing.expectEqual(compat.events.MAX_BATCH_EVENTS, loop.backend.raw.len);
    try std.testing.expectEqual(count, loop.backend.records.len);
    for (0..count) |i| {
        const pair = try compat.wakeup.WakeupSocket.init();
        const object = loop.createObject() catch |err| {
            compat.socket.close(pair.recv_sock);
            compat.socket.close(pair.send_sock);
            return err;
        };
        watches[i] = loop.adoptSocket(object, pair.recv_sock) catch |err| {
            try loop.releaseObject(object);
            compat.socket.close(pair.recv_sock);
            compat.socket.close(pair.send_sock);
            return err;
        };
        peers[i] = pair.send_sock;
        live[i] = true;
        initialized += 1;
        try std.testing.expectEqual(i, watches[i].slot);
        try loop.setInterest(watches[i], .{ .read = true });
    }
    try backend_fixture.preparePollInput(&loop.backend);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    // Consume initial work before observing actual socket notifications.
    _ = try loop.wait(0);
    while (loop.nextReady()) |ready| while (try loop.nextWatchEvent(ready.id)) |_| {};
    for (peers) |peer| try std.testing.expectEqual(1, try compat.net.send(peer, "x", 0));
    try loop.wake();
    var seen: [count]bool = @splat(false);
    var received: usize = 0;
    var woke = false;
    var turns: usize = 0;
    while (received != count or !woke) {
        woke = try loop.wait(100) or woke;
        turns += 1;
        while (loop.nextReady()) |ready| {
            while (try loop.nextWatchEvent(ready.id)) |event| {
                const flags = event.result.ready;
                try std.testing.expect(flags.read and !flags.failed and !flags.terminal);
                try std.testing.expect(!seen[event.id.slot]);
                seen[event.id.slot] = true;
                received += 1;
                var byte: [1]u8 = undefined;
                try std.testing.expectEqual(1, try compat.net.recv(try loop.borrowSocket(event.id), &byte, 0));
                try std.testing.expectEqualSlices(u8, "x", &byte);
            }
        }
    }
    try std.testing.expect(turns >= 2);
    try std.testing.expectEqual(0, loop.ready_count);
    try std.testing.expectEqual(count, loop.watch_count);
    try std.testing.expect(try retire(&loop, &watches, &live) >= 2);
    try std.testing.expectEqual(0, loop.object_count);
    try std.testing.expect(!failing.has_induced_failure);
}

test "event batches: native and poll drain more registrations than one batch without allocating" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| try run(Backend);
}

test "event batches: small and large registration layouts retain only bounded scratch storage" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| {
        for ([_]u32{ 1, 63, 64, 257, 4096 }) |capacity| {
            var loop = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 1, capacity);
            defer loop.deinit();
            const expected = @min(@as(usize, capacity) + 1, compat.events.MAX_BATCH_EVENTS);
            try std.testing.expectEqual(expected, loop.batch.len);
            try std.testing.expectEqual(expected, loop.backend.raw.len);
            try std.testing.expectEqual(capacity, loop.backing.owned.watch_columns.slice().items(.selection).len);
            try std.testing.expectEqual(capacity, loop.watches.len);
            try std.testing.expectEqual(capacity, loop.backend.records.len);
            const registrations = loop.backing.owned.watch_columns.slice().items(.registration);
            try std.testing.expectEqual(@intFromPtr(registrations.ptr), @intFromPtr(loop.backend.records.ptr));
            try std.testing.expectEqual(capacity, loop.backing.owned.watch_columns.capacity);
        }
    }
}

const ImmediateNative = struct {
    pub const supports_runtime_fallback = false;
    pub fn init(_: std.mem.Allocator, _: usize) !@This() {
        return .{};
    }
    pub fn deinit(_: *@This(), _: std.mem.Allocator) void {}
    pub fn update(_: *@This(), _: compat.socket.socket_t, _: usize, _: compat.events.Interest, state: *usize) !void {
        state.* = 1;
    }
    pub fn remove(_: *@This(), _: compat.socket.socket_t, _: usize, state: *usize) !bool {
        state.* = 0;
        return true;
    }
    pub fn wait(_: *@This(), _: []compat.events.NativeEvent, _: i32) !usize {
        return 0;
    }
};

test "event batches: oversized caller output cannot consume the next retirement batch or recycle it early" {
    var backend_state = try backend_fixture.initBackend(compat.events.EventBackend(ImmediateNative), std.testing.allocator, count);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    for (1..count + 1) |token| {
        try backend.register(@intCast(token), .{ .slot = token - 1, .token = token }, .{ .read = true });
        try backend.unregister(@intCast(token), .{ .slot = token - 1, .token = token });
    }
    var output: [count]compat.events.Event = undefined;
    try std.testing.expectEqual(compat.events.MAX_BATCH_EVENTS, try backend.wait(&output, 0));
    for (output[0..compat.events.MAX_BATCH_EVENTS], 1..) |event, token| try std.testing.expectEqual(token, event.detached);
    try std.testing.expectEqual(@as(?u64, count), backend.records[count - 1].token);
    for (backend.records[0 .. count - 1]) |record| try std.testing.expect(record.token == null);
    // The final native identity remains retained until its own notification is consumed.
    try std.testing.expectError(error.DuplicateRegistration, backend.register(count, .{ .slot = count - 1, .token = count }, .{ .read = true }));
    try std.testing.expectEqual(1, try backend.wait(&output, 0));
    try std.testing.expectEqual(count, output[0].detached);
    for (backend.records) |record| try std.testing.expect(record.token == null);
}
