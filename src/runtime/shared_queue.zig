// Bounded destination queues backed by one shared slot pool.
const std = @import("std");
const metrics = @import("metrics.zig");
const time = @import("../platform/mod.zig").compat.time;

/// Producers and consumers share storage; each destination has one consumer.
/// Stop publishers and drain all destinations before destroying storage.
pub fn Queue(comptime Item: type) type {
    return struct {
        const Self = @This();
        const none = std.math.maxInt(usize);
        const Slot = struct { item: Item = undefined, next: usize, enqueued_ns: u64 = 0 };

        pub const Storage = struct {
            allocator: std.mem.Allocator,
            slots: []Slot,
            free_head: usize = 0,
            used: usize = 0,
            mutex: std.Io.Mutex = .init,

            pub fn init(allocator: std.mem.Allocator, capacity: usize) !Storage {
                if (capacity == 0) return error.InvalidQueueCapacity;
                const slots = try allocator.alloc(Slot, capacity);
                for (slots, 0..) |*slot, i| slot.* = .{ .next = if (i + 1 < capacity) i + 1 else none };
                return .{ .allocator = allocator, .slots = slots };
            }

            pub fn deinit(self: *Storage) void {
                std.debug.assert(self.used == 0);
                self.allocator.free(self.slots);
                self.* = undefined;
            }
        };

        storage: *Storage,
        head: usize = none,
        tail: usize = none,
        count: usize = 0,
        published_count: std.atomic.Value(usize) = .init(0),
        peak: usize = 0,
        dropped: usize = 0,

        pub const PushState = enum { queued, full };

        pub fn init(storage: *Storage) Self {
            return .{ .storage = storage };
        }

        pub fn push(self: *Self, item: Item) PushState {
            _ = self.pushBatch(&.{item}) catch return .full;
            return .queued;
        }

        /// Publish all or none. Only the empty-to-nonempty transition needs a wake.
        pub fn pushBatch(self: *Self, items: []const Item) error{Full}!bool {
            if (items.len == 0) return false;
            const storage = self.storage;
            storage.mutex.lockUncancelable(std.Options.debug_io);
            defer storage.mutex.unlock(std.Options.debug_io);
            if (items.len > storage.slots.len - storage.used) {
                self.dropped += items.len;
                return error.Full;
            }
            const notify = self.count == 0;
            const now = time.monotonicNs();
            for (items) |item| {
                const index = storage.free_head;
                const slot = &storage.slots[index];
                storage.free_head = slot.next;
                slot.* = .{ .item = item, .next = none, .enqueued_ns = now };
                if (self.tail != none) storage.slots[self.tail].next = index else self.head = index;
                self.tail = index;
            }
            self.count += items.len;
            self.published_count.store(self.count, .seq_cst);
            storage.used += items.len;
            self.peak = @max(self.peak, self.count);
            return notify;
        }

        /// Transfers payload ownership and immediately returns the queue slot.
        pub fn drainTo(self: *Self, output: []Item) usize {
            if (output.len == 0 or self.published_count.load(.seq_cst) == 0) return 0;
            const storage = self.storage;
            storage.mutex.lockUncancelable(std.Options.debug_io);
            defer storage.mutex.unlock(std.Options.debug_io);
            const count = @min(output.len, self.count);
            for (output[0..count]) |*item| {
                const index = self.head;
                const slot = &storage.slots[index];
                item.* = slot.item;
                self.head = slot.next;
                slot.next = storage.free_head;
                storage.free_head = index;
            }
            self.count -= count;
            self.published_count.store(self.count, .seq_cst);
            storage.used -= count;
            if (self.count == 0) self.tail = none;
            return count;
        }

        pub fn len(self: *const Self) usize {
            return self.published_count.load(.seq_cst);
        }

        pub fn queueStats(self: *Self) metrics.QueueMetrics {
            self.storage.mutex.lockUncancelable(std.Options.debug_io);
            defer self.storage.mutex.unlock(std.Options.debug_io);
            return .{
                .depth = self.count,
                .peak = self.peak,
                .dropped = self.dropped,
                .max_len = self.storage.slots.len,
                .oldest_age_ms = if (self.head == none) 0 else @intCast(@min((time.monotonicNs() -| self.storage.slots[self.head].enqueued_ns) / std.time.ns_per_ms, std.math.maxInt(u32))),
            };
        }

        pub fn deinit(self: *Self) void {
            std.debug.assert(self.count == 0);
            self.* = undefined;
        }
    };
}
