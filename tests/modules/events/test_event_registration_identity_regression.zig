// Canonical watch slots directly address native records while full tokens gate incarnation reuse.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const events = compat.events;
const owner = wizdns.runtime.owner_loop;
const PollBackend = events.EventBackend(wizdns.internals.platform.events_poll.Native);
const count = 257;

const MetadataNative = struct {
    pub const supports_runtime_fallback = false;
    fail_update: bool = false,
    pub fn init(_: std.mem.Allocator, _: usize) !@This() {
        return .{};
    }
    pub fn deinit(_: *@This(), _: std.mem.Allocator) void {}
    pub fn update(self: *@This(), _: compat.socket.socket_t, key: usize, _: events.Interest, state: *usize) !void {
        state.* = key;
        if (self.fail_update) return error.NativeUpdateFailed;
    }
    pub fn remove(_: *@This(), _: compat.socket.socket_t, _: usize, state: *usize) !bool {
        state.* = 0;
        return true;
    }
    pub fn wait(_: *@This(), _: []events.NativeEvent, _: i32) !usize {
        return 0;
    }
};

fn identity(slot: usize) events.RegistrationId {
    return .{ .slot = slot, .token = switch (slot) {
        0 => 0,
        1 => std.math.maxInt(u64),
        else => @as(u64, @intCast(slot)) << 32 | (count - slot),
    } };
}

test "registration identity: direct sparse slots retain failed and queued incarnations without allocating" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const Backend = events.EventBackend(MetadataNative);
    var records: [count]Backend.Record = undefined;
    var native_records: [count]Backend.NativeRecord = undefined;
    var backend = try Backend.init(failing.allocator(), &records, &native_records, null);
    defer backend.deinit();
    try std.testing.expectEqual(@intFromPtr(&records), @intFromPtr(backend.records.ptr));
    var output: [1]events.Event = undefined;
    defer {
        for (backend.records, 0..) |record, slot| if (record.token) |token| {
            backend.unregister(record.fd, .{ .slot = slot, .token = token }) catch unreachable;
        };
        while (backend.detached_head != std.math.maxInt(usize)) _ = backend.wait(&output, 0) catch unreachable;
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    // Metadata-only native methods never use these fd numbers in a syscall.
    for (0..count) |i| {
        const slot = (i * 17) % count;
        const id = identity(slot);
        backend.native.implementation.preferred.fail_update = slot == 200;
        if (slot == 200) {
            try std.testing.expectError(error.NativeUpdateFailed, backend.register(@intCast(slot + 1), id, .{ .read = true }));
        } else try backend.register(@intCast(slot + 1), id, .{ .read = true });
        try std.testing.expectEqual(@as(?u64, id.token), backend.records[slot].token);
        try std.testing.expectEqual(slot + 1, backend.records[slot].native_state);
        try std.testing.expectError(error.DuplicateRegistration, backend.register(@intCast(slot + 1), id, .{}));
    }
    backend.native.implementation.preferred.fail_update = false;
    const outside = events.RegistrationId{ .slot = count, .token = 0 };
    try std.testing.expectError(error.CapacityExceeded, backend.register(999, outside, .{}));
    try std.testing.expectError(error.UnknownRegistration, backend.modify(999, outside, .{}));
    try std.testing.expectError(error.UnknownRegistration, backend.unregister(999, outside));
    for (0..count) |slot| {
        const id = identity(slot);
        try backend.modify(@intCast(slot + 1), id, .{ .write = true });
        try std.testing.expectError(error.InvalidRegistration, backend.modify(999, id, .{}));
        try std.testing.expectError(error.UnknownRegistration, backend.modify(@intCast(slot + 1), .{ .slot = slot, .token = id.token ^ 1 }, .{}));
    }
    for ([_]usize{ 0, 128, 256 }) |slot| {
        try backend.unregister(@intCast(slot + 1), identity(slot));
        try std.testing.expectError(error.DuplicateRegistration, backend.register(@intCast(slot + 1), .{ .slot = slot, .token = identity(slot).token ^ 1 }, .{}));
    }
    for ([_]usize{ 0, 128, 256 }) |slot| {
        const previous = identity(slot);
        try std.testing.expectEqual(1, try backend.wait(&output, 0));
        try std.testing.expectEqual(previous.token, output[0].detached);
        const replacement = events.RegistrationId{ .slot = slot, .token = previous.token ^ 1 };
        try backend.register(@intCast(slot + 1), replacement, .{});
        try std.testing.expectError(error.UnknownRegistration, backend.modify(@intCast(slot + 1), previous, .{}));
        try std.testing.expectError(error.UnknownRegistration, backend.unregister(@intCast(slot + 1), previous));
        try backend.modify(@intCast(slot + 1), replacement, .{ .read = true });
    }
    try std.testing.expect(!failing.has_induced_failure);
}

fn sparseWatch(comptime Backend: type) !void {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var loop = try owner.OwnerLoop(Backend, void).init(failing.allocator(), 1, 3);
    defer loop.deinit();
    const object = try loop.createObject();
    defer loop.releaseObject(object) catch unreachable;
    var pairs: [3]compat.wakeup.WakeupSocket = undefined;
    var watches: [3]owner.WatchId = undefined;
    var initialized: usize = 0;
    defer {
        for (watches[0..initialized]) |watch| loop.closeSocket(watch) catch unreachable;
        while (loop.watch_count != 0) {
            _ = loop.wait(100) catch unreachable;
            while (loop.nextReady()) |ready| while (loop.nextWatchEvent(ready.id) catch unreachable) |event| {
                std.debug.assert(event.result == .closed);
            };
        }
        for (pairs[0..initialized]) |pair| compat.socket.close(pair.send_sock);
    }
    for (&pairs, &watches) |*pair, *watch| {
        pair.* = try compat.wakeup.WakeupSocket.init();
        watch.* = loop.adoptSocket(object, pair.recv_sock) catch |err| {
            pair.deinit();
            return err;
        };
        initialized += 1;
    }
    try loop.setInterest(watches[2], .{ .read = true });
    try std.testing.expect(loop.backend.records[0].token == null and loop.backend.records[1].token == null);
    const token = @as(u64, watches[2].generation) << 32 | watches[2].slot;
    try std.testing.expectEqual(@as(?u64, token), loop.backend.records[watches[2].slot].token);
    try @import("../../support/platform/event_backend.zig").preparePollInput(&loop.backend);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    _ = try loop.wait(0);
    while (loop.nextReady()) |ready| while (try loop.nextWatchEvent(ready.id)) |_| {};
    pairs[2].trigger();
    _ = try loop.wait(100);
    const ready = loop.nextReady().?;
    const event = (try loop.nextWatchEvent(ready.id)).?;
    try std.testing.expectEqual(watches[2], event.id);
    try std.testing.expect(event.result.ready.read);
    try std.testing.expect((try loop.nextWatchEvent(ready.id)) == null);
    try pairs[2].drain();
    try std.testing.expect(!failing.has_induced_failure);
}

test "registration identity: native and poll use the canonical sparse WatchId slot" {
    inline for (.{ events.Backend, PollBackend }) |Backend| try sparseWatch(Backend);
}

test "registration storage: failed initialization and repeated backend lifetimes retain caller records" {
    const Backend = events.EventBackend(MetadataNative);
    var records: [3]Backend.Record = undefined;
    var native_records: [3]Backend.NativeRecord = undefined;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, Backend.init(failing.allocator(), &records, &native_records, null));
    try std.testing.expect(failing.has_induced_failure);
    for (0..2) |incarnation| {
        var backend = try Backend.init(std.testing.allocator, &records, &native_records, null);
        defer backend.deinit();
        const id = events.RegistrationId{ .slot = 2, .token = incarnation };
        try backend.register(7, id, .{ .read = true });
        try backend.unregister(7, id);
        var output: [1]events.Event = undefined;
        try std.testing.expectEqual(1, try backend.wait(&output, 0));
        try std.testing.expectEqual(id.token, output[0].detached);
    }
    for (&records) |*record| try std.testing.expect(record.token == null);
}
