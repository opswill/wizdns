// Resolver shard controls preserve bounded FIFO publication and initialization rollback.
const std = @import("std");
const wizdns = @import("wizdns");
const Control = wizdns.internals.upstream.resolver.runtime_control.Control;

fn expectWake(control: *Control) !void {
    try std.testing.expect((try control.owner.wait(0)).control);
}

fn expectBatch(control: *Control, expected: []const usize) !void {
    const batch = control.takeBatch();
    defer batch.deinit();
    try std.testing.expectEqualSlices(usize, expected, batch.items);
}

test "resolver control: duplicate publication preserves first arrival order and lane reuse" {
    var control = try Control.init(std.testing.allocator, 4, 1);
    defer control.deinit();
    try expectBatch(&control, &.{});
    for ([_]usize{ 2, 0, 2, 3, 0, 1, 3 }) |lane| control.notify(lane);
    try expectWake(&control);
    try expectBatch(&control, &.{ 2, 0, 3, 1 });
    try expectBatch(&control, &.{});
    for ([_]usize{ 1, 3, 0, 2, 1 }) |lane| control.notify(lane);
    try expectWake(&control);
    try expectBatch(&control, &.{ 1, 3, 0, 2 });
}

test "resolver control: concurrent republication leaves borrowed batch intact and wakes next turn" {
    const Publisher = struct {
        fn run(control: *Control) void {
            for (0..64) |_| {
                control.notify(1);
                control.notify(2);
            }
        }
    };
    var control = try Control.init(std.testing.allocator, 3, 1);
    defer control.deinit();
    control.notify(2);
    try expectWake(&control);
    {
        const borrowed = control.takeBatch();
        defer borrowed.deinit();
        const publisher = try std.Thread.spawn(.{}, Publisher.run, .{&control});
        // Publishers mutate only the other phase while this slice remains borrowed.
        const intact_during_publish = std.mem.eql(usize, &.{2}, borrowed.items);
        publisher.join();
        try std.testing.expect(intact_during_publish);
        try std.testing.expectEqualSlices(usize, &.{2}, borrowed.items);
    }
    try expectWake(&control);
    try expectBatch(&control, &.{ 1, 2 });
}

fn initializeAndRelease(allocator: std.mem.Allocator) !void {
    var control = try Control.init(allocator, 3, 1);
    defer control.deinit();
    control.notify(2);
    try expectWake(&control);
    try expectBatch(&control, &.{2});
}

test "resolver control: initialization rolls back every allocation and rejects zero capacity" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initializeAndRelease, .{});
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.InvalidCapacity, Control.init(failing.allocator(), 0, 1));
}

test "resolver control: native wake coalesces without publishing a lane and rearms after consumption" {
    var control = try Control.init(std.testing.allocator, 2, 1);
    defer control.deinit();
    try std.testing.expect(!(try control.owner.wait(0)).control);
    for (0..32) |_| control.wake();
    try expectWake(&control);
    try expectBatch(&control, &.{});
    try std.testing.expect(!(try control.owner.wait(0)).control);
    control.notify(1);
    try expectWake(&control);
    try expectBatch(&control, &.{1});
    try std.testing.expect(!(try control.owner.wait(0)).control);
}

test "resolver control: cross thread native wake interrupts owner wait" {
    const Waiter = struct {
        control: *Control,
        entering: std.atomic.Value(bool) = .init(false),
        ready: bool = false,
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            self.entering.store(true, .release);
            const batch = self.control.owner.wait(2000) catch |err| {
                self.failure = err;
                return;
            };
            self.ready = batch.control;
        }
    };
    var control = try Control.init(std.testing.allocator, 1, 1);
    defer control.deinit();
    var waiter: Waiter = .{ .control = &control };
    const thread = try std.Thread.spawn(.{}, Waiter.run, .{&waiter});
    while (!waiter.entering.load(.acquire)) std.atomic.spinLoopHint();
    control.notify(0);
    thread.join();
    if (waiter.failure) |err| return err;
    try std.testing.expect(waiter.ready);
    try expectBatch(&control, &.{0});
}

test "resolver control: final publisher wake remains valid after owner socket drain" {
    var control = try Control.init(std.testing.allocator, 2, 1);
    defer control.deinit();
    var sockets = try wizdns.platform.compat.wakeup.WakeupSocket.init();
    defer sockets.deinit();
    try control.owner.refreshSockets(0, .{ .fd = sockets.recv_sock, .interest = .{ .read = true } }, true);
    _ = try control.owner.wait(0);
    try std.testing.expect(control.owner.nextSocket() == null);
    control.owner.drain(false);
    try std.testing.expect(control.owner.loop.objectForSocket(sockets.recv_sock) == null);
    const Publisher = struct {
        fn run(owner_control: *Control) void {
            owner_control.notify(1);
        }
    };
    const publisher = try std.Thread.spawn(.{}, Publisher.run, .{&control});
    publisher.join();
    try expectWake(&control);
    try expectBatch(&control, &.{1});
    // Draining returns the borrowed socket without closing its independent owner.
    sockets.trigger();
    try wizdns.platform.compat.net.waitReadable(sockets.recv_sock, 1000);
}

test "resolver control: publication before batch detach shares its wake and rearms after detach" {
    var control = try Control.init(std.testing.allocator, 2, 1);
    defer control.deinit();
    control.notify(0);
    try expectWake(&control);
    // The consumed wake covers every lane published before the owner detaches the FIFO.
    control.notify(0);
    control.notify(1);
    try std.testing.expect(!(try control.owner.wait(0)).control);
    try expectBatch(&control, &.{ 0, 1 });
    control.notify(0);
    try expectWake(&control);
    try expectBatch(&control, &.{0});
}

test "resolver control: full phase buffers survive parallel republication and repeated reuse without allocation" {
    const count = 257;
    const Publisher = struct {
        fn run(control: *Control, started: *std.Io.Event) void {
            started.set(std.testing.io);
            for (0..8) |_| for (0..count) |index| control.notify(count - index - 1);
        }
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var control = try Control.init(failing.allocator(), count, 1);
    defer control.deinit();
    try std.testing.expectEqual(count, control.storage.capacity);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var expected: [count]usize = undefined;
    for (0..8) |round| {
        if (round % 2 == 0) try expectBatch(&control, &.{});
        for (&expected, 0..) |*value, index| {
            value.* = (index * 17 + round) % count;
            control.notify(value.*);
            control.notify(value.*);
        }
        try expectWake(&control);
        var started: std.Io.Event = .unset;
        {
            const borrowed = control.takeBatch();
            const publisher = std.Thread.spawn(.{}, Publisher.run, .{ &control, &started }) catch |err| {
                borrowed.deinit();
                return err;
            };
            defer publisher.join();
            defer borrowed.deinit();
            const columns = control.storage.slice();
            const storage = if (borrowed.phase == 0) columns.items(.first) else columns.items(.second);
            try std.testing.expectEqual(@intFromPtr(storage.ptr), @intFromPtr(borrowed.items.ptr));
            started.waitUncancelable(std.testing.io);
            try std.testing.expectEqualSlices(usize, &expected, borrowed.items);
            // Release the old phase while the producer may still be writing the new one.
        }
        try expectWake(&control);
        {
            const next = control.takeBatch();
            defer next.deinit();
            try std.testing.expectEqual(count, next.items.len);
            for (next.items, 0..) |index, position| try std.testing.expectEqual(count - position - 1, index);
        }
        try expectBatch(&control, &.{});
    }
    try std.testing.expect(!failing.has_induced_failure);
}

fn stopDuringBatch(control: *Control) error{DispatchFailed}!void {
    const batch = control.takeBatch();
    defer batch.deinit();
    control.notify(1);
    return error.DispatchFailed;
}

test "resolver control: an aborted dispatch releases its phase without dropping later publications" {
    var control = try Control.init(std.testing.allocator, 2, 1);
    defer control.deinit();
    control.notify(0);
    control.notify(1);
    try expectWake(&control);
    try std.testing.expectError(error.DispatchFailed, stopDuringBatch(&control));
    try std.testing.expect(!control.batch_active);
    try expectWake(&control);
    try expectBatch(&control, &.{1});
    control.notify(0);
    try expectWake(&control);
    try expectBatch(&control, &.{0});
}

test "resolver control: shared lane initialization exhaustion releases all partial identities" {
    const Owner = wizdns.internals.upstream.resolver.socket_owner.Owner;
    var storage = try Owner.Storage.init(std.testing.allocator, 1, 1);
    defer storage.deinit();
    try std.testing.expectError(error.CapacityExceeded, Control.initShared(std.testing.allocator, 2, &storage));
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expectEqual(0, storage.users);
    var control = try Control.initShared(std.testing.allocator, 1, &storage);
    defer control.deinit();
    control.notify(0);
    try expectWake(&control);
    try expectBatch(&control, &.{0});
}
