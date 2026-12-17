// Async queue primitives for observability logger.

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;

pub const MAX_SCOPE_BYTES: usize = 64;

pub fn Types(comptime Level: type, comptime max_message_bytes: usize) type {
    return struct {
        pub const Item = struct {
            level: Level,
            scope_len: u8,
            scope_buf: [MAX_SCOPE_BYTES]u8,
            has_request_id: bool,
            request_id: [8]u8,
            now_ns: u64,
            msg_len: u16,
            msg_buf: [max_message_bytes]u8,

            pub fn scope(self: *const Item) []const u8 {
                return self.scope_buf[0..self.scope_len];
            }
        };

        pub const QueuePollResult = struct {
            has_item: bool,
            stopping: bool,
            remaining_count: usize,
        };

        pub const DroppedSummary = struct {
            debug: usize,
            info: usize,
            warn: usize,
            err: usize,
        };

        pub const State = struct {
            mutex: std.Io.Mutex = .init,
            not_empty: std.Io.Condition = .init,

            items: []Item = &[_]Item{},
            head: usize = 0,
            tail: usize = 0,
            count: usize = 0,
            high_water: usize = 0,
            low_priority_limit: usize = 0,

            dropped_debug: usize = 0,
            dropped_info: usize = 0,
            dropped_warn: usize = 0,
            dropped_error: usize = 0,
            has_dropped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            dropped_debug_total: u64 = 0,
            dropped_info_total: u64 = 0,
            dropped_warn_total: u64 = 0,
            dropped_error_total: u64 = 0,
            slow_sink_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),

            stopping: bool = false,
            thread: ?std.Thread = null,

            pub fn init(self: *State, allocator: std.mem.Allocator, queue_capacity: usize) !void {
                if (queue_capacity == 0) return error.InvalidQueueCapacity;
                self.* = .{};
                self.items = try allocator.alloc(Item, queue_capacity);
                const high_priority_reserve = @max(@as(usize, 1), self.items.len / 8);
                self.low_priority_limit = self.items.len - high_priority_reserve;
            }

            pub fn deinit(self: *State, allocator: std.mem.Allocator) void {
                if (self.items.len != 0) allocator.free(self.items);
                self.items = &[_]Item{};
            }
        };
    };
}

pub fn Handler(comptime Ctx: type, comptime Level: type) type {
    return struct {
        pub fn enqueue(
            self: *Ctx,
            level: Level,
            scope: []const u8,
            has_request_id: bool,
            request_id: [8]u8,
            now_ns: u64,
            msg: []const u8,
        ) void {
            self.async.mutex.lockUncancelable(self.io);
            defer self.async.mutex.unlock(self.io);

            if (self.async.stopping) return;

            switch (level) {
                .debug, .info => {
                    if (self.async.count >= self.async.low_priority_limit) {
                        if (level == .debug) {
                            self.async.dropped_debug += 1;
                            self.async.dropped_debug_total += 1;
                        } else {
                            self.async.dropped_info += 1;
                            self.async.dropped_info_total += 1;
                        }
                        self.async.has_dropped.store(true, .release);
                        return;
                    }
                },
                .warn, .err => {
                    if (self.async.count == self.async.items.len) {
                        if (level == .warn) {
                            self.async.dropped_warn += 1;
                            self.async.dropped_warn_total += 1;
                        } else {
                            self.async.dropped_error += 1;
                            self.async.dropped_error_total += 1;
                        }
                        self.async.has_dropped.store(true, .release);
                        return;
                    }
                },
            }

            const slot = &self.async.items[self.async.tail];
            slot.level = level;
            slot.scope_len = @intCast(@min(scope.len, MAX_SCOPE_BYTES));
            @memcpy(slot.scope_buf[0..slot.scope_len], scope[0..slot.scope_len]);
            slot.has_request_id = has_request_id;
            slot.request_id = request_id;
            slot.now_ns = now_ns;
            slot.msg_len = @intCast(@min(msg.len, Ctx.MAX_MESSAGE_BYTES));
            @memcpy(slot.msg_buf[0..slot.msg_len], msg[0..slot.msg_len]);
            self.async.tail = (self.async.tail + 1) % self.async.items.len;
            self.async.count += 1;
            self.async.high_water = @max(self.async.high_water, self.async.count);
            self.async.not_empty.signal(self.io);
        }

        pub fn takeDroppedSummary(self: *Ctx) Ctx.DroppedSummary {
            if (!self.async.has_dropped.load(.acquire)) {
                return .{ .debug = 0, .info = 0, .warn = 0, .err = 0 };
            }
            self.async.mutex.lockUncancelable(self.io);
            defer self.async.mutex.unlock(self.io);

            const summary = Ctx.DroppedSummary{
                .debug = self.async.dropped_debug,
                .info = self.async.dropped_info,
                .warn = self.async.dropped_warn,
                .err = self.async.dropped_error,
            };
            self.async.dropped_debug = 0;
            self.async.dropped_info = 0;
            self.async.dropped_warn = 0;
            self.async.dropped_error = 0;
            self.async.has_dropped.store(false, .release);
            return summary;
        }

        pub fn pop(self: *Ctx, out: *Ctx.AsyncItem) Ctx.QueuePollResult {
            self.async.mutex.lockUncancelable(self.io);
            defer self.async.mutex.unlock(self.io);

            while (self.async.count == 0 and !self.async.stopping) {
                self.async.not_empty.waitUncancelable(self.io, &self.async.mutex);
            }
            if (self.async.count == 0 and self.async.stopping) {
                return .{ .has_item = false, .stopping = true, .remaining_count = 0 };
            }

            const slot = &self.async.items[self.async.head];
            copyAsyncItem(out, slot);
            self.async.head = (self.async.head + 1) % self.async.items.len;
            self.async.count -= 1;
            return .{ .has_item = true, .stopping = self.async.stopping, .remaining_count = self.async.count };
        }

        pub fn tryPop(self: *Ctx, out: *Ctx.AsyncItem) Ctx.QueuePollResult {
            self.async.mutex.lockUncancelable(self.io);
            defer self.async.mutex.unlock(self.io);

            if (self.async.count == 0) {
                return .{ .has_item = false, .stopping = self.async.stopping, .remaining_count = 0 };
            }

            const slot = &self.async.items[self.async.head];
            copyAsyncItem(out, slot);
            self.async.head = (self.async.head + 1) % self.async.items.len;
            self.async.count -= 1;
            return .{ .has_item = true, .stopping = self.async.stopping, .remaining_count = self.async.count };
        }

        fn copyAsyncItem(dst: *Ctx.AsyncItem, src: *const Ctx.AsyncItem) void {
            dst.level = src.level;
            dst.scope_len = src.scope_len;
            @memcpy(dst.scope_buf[0..dst.scope_len], src.scope_buf[0..src.scope_len]);
            dst.has_request_id = src.has_request_id;
            dst.request_id = src.request_id;
            dst.now_ns = src.now_ns;
            dst.msg_len = src.msg_len;
            @memcpy(dst.msg_buf[0..dst.msg_len], src.msg_buf[0..src.msg_len]);
        }
    };
}
