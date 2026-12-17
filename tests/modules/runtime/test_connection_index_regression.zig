// Stream owners share stable liveness nodes while retaining local lookup and address-reuse isolation.
const std = @import("std");
const wizdns = @import("wizdns");
const Index = wizdns.runtime.listener.connection_index.Index;
const Storage = wizdns.runtime.listener.connection_index.Storage;
const Runtime = wizdns.runtime.listener.stream_runtime.Runtime;
const Capacity = wizdns.runtime.capacity.Capacity;

test "connection index: one owner uses all shared nodes and address reuse cannot revive another owner" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var connections: Capacity = .{ .limit = 257 };
    var runtime = try Runtime.init(failing.allocator(), .{ .poller_count = 8 }, &connections);
    defer runtime.deinit();
    const storage = runtime.connection_storage;
    try std.testing.expectEqual(265, storage.slots.len);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var owners: [8]Index = undefined;
    for (&owners) |*owner| owner.* = Index.initShared(storage);
    var objects: [266]u8 = @splat(0);
    for (objects[0..265]) |*object| try owners[0].add(object);
    try std.testing.expectError(error.CapacityExceeded, owners[7].add(&objects[265]));
    for ([_]usize{ 0, 128, 264 }) |i| {
        try std.testing.expect(owners[0].remove(&objects[i]));
        try owners[1].add(&objects[i]);
        try std.testing.expect(!owners[0].contains(&objects[i]));
        try std.testing.expect(!owners[0].remove(&objects[i]));
        try std.testing.expect(owners[1].contains(&objects[i]));
    }
    for (objects[0..265], 0..) |*object, i| {
        const owner = if (i == 0 or i == 128 or i == 264) &owners[1] else &owners[0];
        try std.testing.expect(owner.contains(object));
        try std.testing.expect(owner.remove(object));
        try std.testing.expect(!owner.remove(object));
    }
    for (&owners) |*owner| try std.testing.expect(owner.tree.root == null);
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expectEqual(0, connections.active.load(.acquire));
    try std.testing.expect(!failing.has_induced_failure);
}

test "connection index: W greater than C retains source callbacks without expanding admission" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var connections: Capacity = .{ .limit = 1 };
    var runtime = try Runtime.init(failing.allocator(), .{ .poller_count = 8 }, &connections);
    defer runtime.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var owners: [8]Index = undefined;
    for (&owners) |*owner| owner.* = Index.initShared(runtime.connection_storage);
    var sources: [8]u8 = @splat(0);
    // Each source has transferred its credit but has not returned from the handoff callback.
    for (&sources, &owners) |*source, *owner| {
        try runtime.tryAdmitAcceptedConnection();
        try owner.add(source);
        connections.release();
    }
    var target: u8 = 0;
    try runtime.tryAdmitAcceptedConnection();
    try owners[0].add(&target);
    try std.testing.expectEqual(9, runtime.connection_storage.used);
    try std.testing.expectEqual(1, runtime.snapshot(.{}).active_units);
    try std.testing.expectError(error.ListenerAdmissionActiveUnitsExceeded, runtime.tryAdmitAcceptedConnection());
    try std.testing.expect(owners[0].remove(&target));
    connections.release();
    for (&sources, &owners) |*source, *owner| try std.testing.expect(owner.remove(source));
    try std.testing.expect(!failing.has_induced_failure);
}

const Worker = struct {
    index: Index,
    objects: [3]u8 = @splat(0),
    failed: std.atomic.Value(bool) = .init(false),

    fn run(self: *@This()) void {
        for (0..1000) |_| {
            self.index.add(&self.objects[0]) catch {
                self.failed.store(true, .release);
                return;
            };
            defer _ = self.index.remove(&self.objects[0]);
            self.index.add(&self.objects[1]) catch {
                self.failed.store(true, .release);
                return;
            };
            defer _ = self.index.remove(&self.objects[1]);
            if (!self.index.contains(&self.objects[0]) or !self.index.contains(&self.objects[1]) or self.index.contains(&self.objects[2])) {
                self.failed.store(true, .release);
                return;
            }
        }
    }
};

test "connection index: concurrent owners register check and release without allocating" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const storage = try Storage.create(failing.allocator(), 8);
    defer storage.destroy();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    var initialized: usize = 0;
    defer for (threads[0..initialized]) |thread| thread.join();
    for (&workers) |*worker| worker.* = .{ .index = Index.initShared(storage) };
    for (&threads, &workers) |*thread, *worker| {
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        initialized += 1;
    }
    for (threads) |thread| thread.join();
    initialized = 0;
    for (&workers) |*worker| {
        try std.testing.expect(!worker.failed.load(.acquire));
        try std.testing.expect(worker.index.tree.root == null);
    }
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expect(!failing.has_induced_failure);
}

fn initialize(allocator: std.mem.Allocator) !void {
    var connections: Capacity = .{ .limit = 32 };
    var runtime = try Runtime.init(allocator, .{ .poller_count = 8 }, &connections);
    defer runtime.deinit();
    var index = Index.initShared(runtime.connection_storage);
    var object: u8 = 0;
    try index.add(&object);
    try std.testing.expect(index.remove(&object));
}

test "connection index: startup allocations roll back and capacity arithmetic does not wrap" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initialize, .{});
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var connections: Capacity = .{ .limit = std.math.maxInt(usize) };
    try std.testing.expectError(error.Overflow, Runtime.init(failing.allocator(), .{ .poller_count = 1 }, &connections));
    try std.testing.expect(!failing.has_induced_failure);
}
