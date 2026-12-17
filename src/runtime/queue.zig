// src/runtime/queue.zig - 有界并发队列与 worker 调度

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const runtime_metrics = @import("./metrics.zig");
const compat_time = @import("../platform/mod.zig").compat.time;

pub fn pushAndWake(queue: anytype, item: anytype, wakeup: anytype) @TypeOf(queue.*.push(item)) {
    const state = queue.*.push(item);
    // Producers reserve before publishing, so only the publish itself is a safe
    // wake edge. The owner waker coalesces repeated triggers.
    if (state == .queued) wakeup.*.trigger();
    return state;
}

pub fn ResultQueue(comptime Item: type) type {
    return struct {
        const Self = @This();
        const Slot = struct {
            value: Item,
            enqueued_ns: u64,
            sequence: std.atomic.Value(usize),
        };

        allocator: std.mem.Allocator,
        slots: []Slot = &[_]Slot{},
        slot_mask: usize = 0,
        slot_count: usize = 0,
        head_index: usize = 0,
        tail_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        item_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        peak_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        dropped_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        oldest_enqueue_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
        max_len: usize,

        pub const PushState = enum {
            queued,
            full,
            failed,
        };

        pub fn init(allocator: std.mem.Allocator, max_len: usize) !Self {
            if (max_len == 0) return error.InvalidQueueCapacity;
            const slot_count = std.math.ceilPowerOfTwo(usize, max_len) catch return error.QueueCapacityTooLarge;
            const slots = try allocator.alloc(Slot, slot_count);
            errdefer allocator.free(slots);

            for (slots, 0..) |*slot, idx| {
                slot.* = .{
                    .value = undefined,
                    .enqueued_ns = 0,
                    .sequence = std.atomic.Value(usize).init(idx),
                };
            }

            const self: Self = .{
                .allocator = allocator,
                .slots = slots,
                .slot_mask = slot_count - 1,
                .slot_count = slot_count,
                .max_len = max_len,
            };
            return self;
        }

        pub fn push(self: *Self, item: Item) PushState {
            const now_ns = compat_time.monotonicNs();
            const prev_count = blk: {
                var count = self.item_count.load(.acquire);
                while (true) {
                    if (count >= self.max_len) {
                        _ = self.dropped_count.fetchAdd(1, .monotonic);
                        return .full;
                    }
                    if (self.item_count.cmpxchgWeak(count, count + 1, .acq_rel, .acquire)) |actual| {
                        count = actual;
                        continue;
                    }
                    break :blk count;
                }
            };

            while (true) {
                const tail = self.tail_index.load(.acquire);
                const slot = &self.slots[tail & self.slot_mask];
                const seq = slot.sequence.load(.acquire);
                if (seq == tail) {
                    if (self.tail_index.cmpxchgWeak(tail, tail + 1, .acq_rel, .acquire)) |_| {
                        std.atomic.spinLoopHint();
                        continue;
                    }

                    slot.value = item;
                    slot.enqueued_ns = now_ns;
                    slot.sequence.store(tail + 1, .release);

                    const count = prev_count + 1;
                    if (prev_count == 0) {
                        self.oldest_enqueue_ns.store(now_ns, .release);
                    }

                    var peak = self.peak_count.load(.monotonic);
                    while (count > peak) {
                        peak = self.peak_count.cmpxchgWeak(peak, count, .monotonic, .monotonic) orelse break;
                    }

                    return .queued;
                }

                if (seq < tail) {
                    // 容量准入已确保 ring 至少有一个可用槽；若仍观察到满槽，
                    // 说明队列内部不变量异常。回滚计数并显式失败，避免热路径崩溃。
                    _ = self.item_count.fetchSub(1, .acq_rel);
                    _ = self.dropped_count.fetchAdd(1, .monotonic);
                    return .failed;
                }

                std.atomic.spinLoopHint();
            }
        }

        /// Single consumer; bounded by caller storage and never allocates.
        pub fn drainTo(self: *Self, output: []Item) usize {
            const take = @min(output.len, self.item_count.load(.acquire));
            var drained: usize = 0;
            while (drained < take) : (drained += 1) {
                const head = self.head_index;
                const slot = &self.slots[head & self.slot_mask];
                if (slot.sequence.load(.acquire) != head + 1) break;
                output[drained] = slot.value;
                self.head_index = head + 1;
                slot.sequence.store(head + self.slot_count, .release);
            }
            if (drained != 0) _ = self.item_count.fetchSub(drained, .acq_rel);
            if (self.item_count.load(.acquire) == 0) {
                self.oldest_enqueue_ns.store(0, .release);
            } else {
                self.oldest_enqueue_ns.store(self.peekOldestEnqueueNs(), .release);
            }
            return drained;
        }

        pub fn len(self: *Self) usize {
            return self.item_count.load(.acquire);
        }

        pub fn maxLen(self: *Self) usize {
            return self.max_len;
        }

        pub fn queueStats(self: *Self) runtime_metrics.QueueMetrics {
            const depth = self.item_count.load(.acquire);
            return .{
                .depth = depth,
                .peak = self.peak_count.load(.monotonic),
                .dropped = self.dropped_count.load(.monotonic),
                .max_len = self.max_len,
                .oldest_age_ms = blk: {
                    if (depth == 0) break :blk 0;
                    const oldest_ns = self.oldest_enqueue_ns.load(.acquire);
                    if (oldest_ns == 0) break :blk 0;
                    const now_ns = compat_time.monotonicNs();
                    if (now_ns <= oldest_ns) break :blk 0;
                    break :blk @intCast(@min((now_ns - oldest_ns) / std.time.ns_per_ms, std.math.maxInt(u32)));
                },
            };
        }

        pub fn deinit(self: *Self) void {
            if (self.slots.len != 0) {
                self.allocator.free(self.slots);
            }
            self.slots = &[_]Slot{};
            self.slot_mask = 0;
            self.slot_count = 0;
            self.head_index = 0;
            self.tail_index.store(0, .release);
            self.item_count.store(0, .release);
            self.peak_count.store(0, .release);
            self.dropped_count.store(0, .release);
            self.oldest_enqueue_ns.store(0, .release);
        }

        fn peekOldestEnqueueNs(self: *const Self) u64 {
            const head = self.head_index;
            if (self.slots.len == 0) return 0;
            const slot = &self.slots[head & self.slot_mask];
            if (slot.sequence.load(.acquire) != head + 1) return 0;
            return slot.enqueued_ns;
        }
    };
}
