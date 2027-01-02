// Shared destination queues retain a global bound under skew, contention and reuse.
const std = @import("std");
const Queue = @import("wizdns").runtime.shared_queue.Queue(u32);

test "shared queue: one destination uses the full pool and returns slots to other destinations" {
    for ([_]usize{ 1, 3, 512 }) |capacity| {
        var storage = try Queue.Storage.init(std.testing.allocator, capacity);
        defer storage.deinit();
        var destinations: [8]Queue = undefined;
        for (&destinations) |*queue| queue.* = .init(&storage);
        defer for (&destinations) |*queue| queue.deinit();
        for (0..capacity) |i| try std.testing.expectEqual(.queued, destinations[7].push(@intCast(i)));
        for (&destinations) |*queue| {
            try std.testing.expectEqual(.full, queue.push(999));
            try std.testing.expectEqual(capacity, queue.queueStats().max_len);
        }
        var batch: [7]u32 = undefined;
        var expected: u32 = 0;
        while (destinations[7].len() != 0) {
            const count = destinations[7].drainTo(&batch);
            for (batch[0..count]) |value| {
                try std.testing.expectEqual(expected, value);
                expected += 1;
            }
        }
        try std.testing.expectEqual(capacity, expected);
        try std.testing.expectEqual(capacity, destinations[0].queueStats().peak);
        for (&destinations, 0..) |*queue, i| {
            try std.testing.expectEqual(.queued, queue.push(@intCast(i)));
            try std.testing.expectEqual(1, queue.drainTo(batch[0..1]));
            try std.testing.expectEqual(i, batch[0]);
        }
        try std.testing.expectEqual(0, storage.used);
    }
}

test "shared queue: concurrent producers publish each payload exactly once without allocations" {
    const Producer = struct {
        fn run(queue: *Queue, base: u32) void {
            for (0..128) |i| std.debug.assert(queue.push(base + @as(u32, @intCast(i))) == .queued);
        }
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Queue.Storage.init(failing.allocator(), 1024);
    defer storage.deinit();
    var queue: Queue = .init(&storage);
    defer queue.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var threads: [8]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    for (&threads, 0..) |*thread, i| {
        thread.* = try std.Thread.spawn(.{}, Producer.run, .{ &queue, @as(u32, @intCast(i * 128)) });
        started += 1;
    }
    var seen: [1024]bool = @splat(false);
    var received: usize = 0;
    while (received != seen.len) {
        var batch: [17]u32 = undefined;
        const count = queue.drainTo(&batch);
        for (batch[0..count]) |value| {
            try std.testing.expect(!seen[value]);
            seen[value] = true;
        }
        received += count;
    }
    for (threads) |thread| thread.join();
    started = 0;
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(0, storage.used);
}

test "shared queue: batch publication preserves FIFO, atomic failure and wake transitions" {
    var storage = try Queue.Storage.init(std.testing.allocator, 4);
    defer storage.deinit();
    var first = Queue.init(&storage);
    defer first.deinit();
    var second = Queue.init(&storage);
    defer second.deinit();
    try std.testing.expect(!try first.pushBatch(&.{}));
    try std.testing.expect(try first.pushBatch(&.{ 1, 2 }));
    try std.testing.expect(!try first.pushBatch(&.{3}));
    try std.testing.expectError(error.Full, second.pushBatch(&.{ 4, 5 }));
    try std.testing.expectEqual(0, second.len());
    try std.testing.expectEqual(2, second.queueStats().dropped);
    var out: [4]u32 = undefined;
    try std.testing.expectEqual(2, first.drainTo(out[0..2]));
    try std.testing.expect(!try first.pushBatch(&.{ 4, 5 }));
    try std.testing.expectEqualSlices(u32, &.{ 3, 4, 5 }, out[0..first.drainTo(&out)]);
    try std.testing.expect(try second.pushBatch(&.{ 6, 7, 8, 9 }));
    try std.testing.expectEqual(4, second.drainTo(&out));
}

test "shared queue: activity preserves the oldest age without adding shared capacities or peaks" {
    var total = @import("wizdns").runtime.metrics.QueueMetrics{ .max_len = 8, .peak = 7 };
    total.addActivity(.{ .depth = 2, .dropped = 1, .oldest_age_ms = 25, .max_len = 8, .peak = 5 });
    total.addActivity(.{ .depth = 3, .dropped = 2, .oldest_age_ms = 10, .max_len = 8, .peak = 4 });
    try std.testing.expectEqual(5, total.depth);
    try std.testing.expectEqual(3, total.dropped);
    try std.testing.expectEqual(25, total.oldest_age_ms);
    try std.testing.expectEqual(8, total.max_len);
    try std.testing.expectEqual(7, total.peak);
}
