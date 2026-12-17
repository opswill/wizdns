// ingress/doh/h1/pending_queue.zig - compacting FIFO queue with cheap head pops

const std = @import("std");

pub fn HeadQueue(comptime T: type) type {
    return struct {
        items: std.ArrayList(T) = .empty,
        head_index: usize = 0,

        const Self = @This();

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            self.items.deinit(allocator);
            self.* = .{};
        }

        pub fn append(self: *Self, allocator: std.mem.Allocator, item: T) !void {
            try self.items.append(allocator, item);
        }

        pub fn count(self: *const Self) usize {
            return self.items.items.len -| self.head_index;
        }

        pub fn peek(self: *const Self) ?T {
            if (self.head_index >= self.items.items.len) return null;
            return self.items.items[self.head_index];
        }

        pub fn popHead(self: *Self) ?T {
            if (self.head_index >= self.items.items.len) return null;
            const item = self.items.items[self.head_index];
            self.head_index += 1;
            self.compact();
            return item;
        }

        pub fn popTail(self: *Self) ?T {
            if (self.head_index >= self.items.items.len) return null;
            return self.items.pop();
        }

        pub fn remove(self: *Self, item: T) bool {
            var index = self.head_index;
            while (index < self.items.items.len) : (index += 1) {
                if (self.items.items[index] != item) continue;
                const last = self.items.items.len - 1;
                if (index < last) {
                    @memmove(self.items.items[index..last], self.items.items[index + 1 .. self.items.items.len]);
                }
                self.items.items.len = last;
                if (self.head_index > self.items.items.len) {
                    self.head_index = self.items.items.len;
                }
                self.compact();
                return true;
            }
            return false;
        }

        pub fn headOffset(self: *const Self) usize {
            return self.head_index;
        }

        fn compact(self: *Self) void {
            if (self.head_index == 0) return;

            if (self.head_index >= self.items.items.len) {
                self.items.clearRetainingCapacity();
                self.head_index = 0;
                return;
            }

            const remaining = self.items.items.len - self.head_index;
            if (self.head_index < remaining) return;
            @memmove(
                self.items.items[0..remaining],
                self.items.items[self.head_index..self.items.items.len],
            );
            self.items.items.len = remaining;
            self.head_index = 0;
        }
    };
}
