// Bounded queue operations.

const std = @import("std");
const capacity = @import("capacity.zig");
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
        head_index: usize = 0,
        tail_index: std.atomic.Value(usize) = .init(0),
        item_count: std.atomic.Value(usize) = .init(0),
        peak_count: std.atomic.Value(usize) = .init(0),
        dropped_count: std.atomic.Value(usize) = .init(0),
        oldest_enqueue_ns: compat_atomic.Value(u64) = .init(0),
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

            for (slots, 0..) |*slot, idx| {
                slot.* = .{
                    .value = undefined,
                    .enqueued_ns = 0,
                    .sequence = .init(idx),
                };
            }

            return .{
                .allocator = allocator,
                .slots = slots,
                .slot_mask = slot_count - 1,
                .max_len = max_len,
            };
        }

        pub fn push(self: *Self, item: Item) PushState {
            const now_ns = compat_time.monotonicNs();
            const prev_count = capacity.tryAcquirePrevious(&self.item_count, self.max_len) orelse {
                _ = self.dropped_count.fetchAdd(1, .monotonic);
                return .full;
            };

            while (true) {
                const tail = self.tail_index.load(.acquire);
                const slot = &self.slots[tail & self.slot_mask];
                const seq = slot.sequence.load(.acquire);
                if (seq == tail) {
                    if (self.tail_index.cmpxchgWeak(tail, tail +% 1, .acq_rel, .acquire)) |_| {
                        std.atomic.spinLoopHint();
                        continue;
                    }

                    slot.value = item;
                    slot.enqueued_ns = now_ns;
                    slot.sequence.store(tail +% 1, .release);

                    if (prev_count == 0) {
                        self.oldest_enqueue_ns.store(now_ns, .release);
                    }

                    var peak = self.peak_count.load(.monotonic);
                    while (prev_count + 1 > peak) {
                        peak = self.peak_count.cmpxchgWeak(peak, prev_count + 1, .monotonic, .monotonic) orelse break;
                    }

                    return .queued;
                }

                // Compare relative positions across sequence rollover.
                if (@as(isize, @bitCast(seq -% tail)) < 0) {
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
                if (slot.sequence.load(.acquire) != head +% 1) break;
                output[drained] = slot.value;
                self.head_index = head +% 1;
                slot.sequence.store(head +% self.slots.len, .release);
            }
            if (drained != 0) _ = self.item_count.fetchSub(drained, .acq_rel);
            self.oldest_enqueue_ns.store(self.peekOldestEnqueueNs(), .release);
            return drained;
        }

        pub fn len(self: *const Self) usize {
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
                    break :blk runtime_metrics.queueAgeMs(oldest_ns);
                },
            };
        }

        pub fn deinit(self: *Self) void {
            self.allocator.free(self.slots);
            self.* = .{ .allocator = self.allocator, .max_len = self.max_len };
        }

        fn peekOldestEnqueueNs(self: *const Self) u64 {
            const head = self.head_index;
            if (self.len() == 0) return 0;
            const slot = &self.slots[head & self.slot_mask];
            if (slot.sequence.load(.acquire) != head +% 1) return 0;
            return slot.enqueued_ns;
        }
    };
}
