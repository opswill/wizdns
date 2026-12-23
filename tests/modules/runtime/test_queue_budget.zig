// Bounded result queue capacity and allocation-free FIFO drain tests.

const std = @import("std");
const wizdns = @import("wizdns");

const runtime_queue = wizdns.runtime.queue;

test "runtime.queue: zero capacity is rejected" {
    try std.testing.expectError(error.InvalidQueueCapacity, runtime_queue.ResultQueue(u32).init(std.testing.allocator, 0));
}

test "runtime.queue: result queue enforces non power of two configured capacity" {
    const Queue = runtime_queue.ResultQueue(u32);

    var queue = try Queue.init(std.testing.allocator, 3);
    defer queue.deinit();

    try std.testing.expectEqual(Queue.PushState.queued, queue.push(1));
    try std.testing.expectEqual(Queue.PushState.queued, queue.push(2));
    try std.testing.expectEqual(Queue.PushState.queued, queue.push(3));
    try std.testing.expectEqual(Queue.PushState.full, queue.push(4));

    const stats = queue.queueStats();
    try std.testing.expectEqual(@as(usize, 3), stats.depth);
    try std.testing.expectEqual(@as(usize, 3), stats.max_len);
    try std.testing.expectEqual(@as(usize, 1), stats.dropped);
}

test "runtime.queue: bounded allocation-free drain preserves FIFO across ring reuse" {
    var queue = try runtime_queue.ResultQueue(u32).init(std.testing.allocator, 3);
    defer queue.deinit();

    // Start just before rollover so both drain and peek cross the sequence boundary.
    const start: usize = std.math.maxInt(usize) - 2;
    queue.head_index = start;
    queue.tail_index.store(start, .monotonic);
    for (0..queue.slots.len) |offset| {
        const position = start +% offset;
        queue.slots[position & queue.slot_mask].sequence.store(position, .monotonic);
    }

    var batch: [2]u32 = undefined;
    for (0..20) |round| {
        const base: u32 = @intCast(round * 3);
        for (0..3) |offset| try std.testing.expectEqual(.queued, queue.push(base + @as(u32, @intCast(offset))));
        try std.testing.expectEqual(@as(usize, 0), queue.drainTo(&.{}));
        try std.testing.expectEqual(@as(usize, 3), queue.len());
        try std.testing.expectEqual(@as(usize, 2), queue.drainTo(&batch));
        try std.testing.expectEqualSlices(u32, &.{ base, base + 1 }, &batch);
        var remainder: [1]u32 = undefined;
        try std.testing.expectEqual(@as(usize, 1), queue.drainTo(&remainder));
        try std.testing.expectEqualSlices(u32, &.{base + 2}, &remainder);
        try std.testing.expectEqual(@as(usize, 0), queue.drainTo(&batch));
        try std.testing.expectEqual(@as(usize, 0), queue.len());
    }
}
