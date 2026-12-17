// Shared object records retain owner identity, payload addresses and generations across owner-local scheduling.
const std = @import("std");
const wizdns = @import("wizdns");
const api = wizdns.runtime.owner_loop;
const compat = wizdns.platform.compat;
const PollBackend = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);

fn skewed(comptime Backend: type) !void {
    const Loop = api.OwnerLoop(Backend, struct { value: usize });
    const capacity = 257;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Loop.Storage.init(failing.allocator(), capacity, 1);
    defer storage.deinit();
    var loops: [8]Loop = undefined;
    var initialized: usize = 0;
    defer for (loops[0..initialized]) |*loop| loop.deinit();
    for (&loops) |*loop| {
        loop.* = try Loop.initShared(failing.allocator(), &storage);
        initialized += 1;
        try std.testing.expectEqual(@intFromPtr(storage.columns.items(.object).ptr), @intFromPtr(loop.objects.ptr));
        try std.testing.expectEqual(@intFromPtr(storage.columns.items(.payload).ptr), @intFromPtr(loop.payloads.ptr));
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var previous: [capacity]api.ObjectId = undefined;
    for (0..8) |round| {
        const loop = &loops[(round * 3) % loops.len];
        var objects: [capacity]api.ObjectId = undefined;
        var created: usize = 0;
        defer for (objects[0..created]) |id| loop.releaseObject(id) catch unreachable;
        for (&objects, 0..) |*id, i| {
            id.* = try loop.createObject();
            created += 1;
            loop.payloads[id.slot] = .{ .value = round * capacity + i };
            try loop.schedule(id.*, .{ .work = true });
            try loop.setDeadline(id.*, 0);
            for (&loops) |*other| if (other != loop) {
                try std.testing.expect(other.objectForSlot(id.slot) == null);
                try std.testing.expectError(error.StaleObject, other.schedule(id.*, .{ .work = true }));
                try std.testing.expectError(error.StaleObject, other.releaseObject(id.*));
            };
        }
        try std.testing.expectEqual(capacity, storage.used);
        for (&loops) |*other| try std.testing.expectError(error.CapacityExceeded, other.createObject());
        if (round != 0) for (previous) |id| try std.testing.expectError(error.StaleObject, loop.schedule(id, .{ .timer = true }));
        _ = try loop.wait(0);
        for (objects, 0..) |expected, i| {
            const ready = loop.nextReady().?;
            try std.testing.expectEqual(expected, ready.id);
            try std.testing.expect(ready.reasons.work and ready.reasons.timer);
            try std.testing.expectEqual(round * capacity + i, loop.payloads[ready.id.slot].value);
        }
        try std.testing.expect(loop.nextReady() == null);
        previous = objects;
        for (objects) |id| try loop.releaseObject(id);
        created = 0;
        try std.testing.expectEqual(0, storage.used);
    }
    try std.testing.expect(!failing.has_induced_failure);
}

test "shared objects: one of eight native and poll owners consumes the entire stable pool without allocation" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| try skewed(Backend);
}

fn concurrent(comptime Backend: type) !void {
    const Loop = api.OwnerLoop(Backend, usize);
    const Worker = struct {
        loop: Loop,
        index: usize,
        err: ?anyerror = null,
        fn execute(self: *@This()) !void {
            for (0..1000) |turn| {
                const id = try self.loop.createObject();
                defer self.loop.releaseObject(id) catch unreachable;
                const expected = self.index * 1000 + turn;
                self.loop.payloads[id.slot] = expected;
                try self.loop.schedule(id, .{ .work = true });
                try self.loop.setDeadline(id, 0);
                _ = try self.loop.wait(0);
                const ready = self.loop.nextReady().?;
                try std.testing.expectEqual(id, ready.id);
                try std.testing.expect(ready.reasons.work and ready.reasons.timer);
                try std.testing.expectEqual(expected, self.loop.payloads[id.slot]);
                try std.testing.expect(self.loop.nextReady() == null);
            }
        }
        fn run(self: *@This()) void {
            self.execute() catch |err| {
                self.err = err;
            };
        }
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Loop.Storage.init(failing.allocator(), 4, 1);
    defer storage.deinit();
    var workers: [4]Worker = undefined;
    var initialized: usize = 0;
    defer for (workers[0..initialized]) |*worker| worker.loop.deinit();
    for (&workers, 0..) |*worker, i| {
        worker.* = .{ .loop = try Loop.initShared(failing.allocator(), &storage), .index = i };
        initialized += 1;
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    for (&threads, &workers) |*thread, *worker| {
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        started += 1;
    }
    for (threads) |thread| thread.join();
    started = 0;
    for (workers) |worker| try std.testing.expect(worker.err == null);
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "shared objects: four owner threads independently schedule deadlines while transferring the same slots" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| try concurrent(Backend);
}

fn initialize(allocator: std.mem.Allocator) !void {
    const Loop = api.OwnerLoop(compat.events.Backend, void);
    var storage = try Loop.Storage.init(allocator, 2, 1);
    defer storage.deinit();
    var first = try Loop.initShared(allocator, &storage);
    defer first.deinit();
    var second = try Loop.initShared(allocator, &storage);
    defer second.deinit();
    const id = try first.createObject();
    try first.releaseObject(id);
    const replacement = try second.createObject();
    defer second.releaseObject(replacement) catch unreachable;
    try std.testing.expectEqual(id.slot, replacement.slot);
    try std.testing.expect(id.generation != replacement.generation);
}

test "shared objects: every initialization allocation rolls back and exhausted identities never wrap" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initialize, .{});
    const Loop = api.OwnerLoop(compat.events.Backend, void);
    var storage = try Loop.Storage.init(std.testing.allocator, 1, 1);
    defer storage.deinit();
    storage.columns.items(.object)[0].generation = std.math.maxInt(u32);
    var loop = try Loop.initShared(std.testing.allocator, &storage);
    const id = try loop.createObject();
    try loop.releaseObject(id);
    try std.testing.expectError(error.CapacityExceeded, loop.createObject());
    loop.deinit();
    storage.incarnation = std.math.maxInt(u64);
    try std.testing.expectError(error.Overflow, Loop.initShared(std.testing.allocator, &storage));
    try std.testing.expectEqual(0, storage.users);
}
