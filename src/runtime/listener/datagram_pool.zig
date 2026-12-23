// Single-consumer datagram buffer pool with concurrent release.

const std = @import("std");

/// `acquire` belongs to one listener owner; `release` may run concurrently.
pub fn SingleConsumerFreeListPool(comptime Node: type, comptime next_field_name: []const u8) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        nodes: []*Node,
        allocated_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        dropped_count: std.atomic.Value(usize) = .init(0),
        local_free: ?*Node = null,
        free_list: std.atomic.Value(?*Node),

        pub fn init(allocator: std.mem.Allocator, max_buffers: usize) !Self {
            return .{
                .allocator = allocator,
                .nodes = try allocator.alloc(*Node, max_buffers),
                .free_list = std.atomic.Value(?*Node).init(null),
            };
        }

        pub fn deinit(self: *Self) void {
            const allocated_count = self.allocated_count.load(.acquire);
            for (self.nodes[0..allocated_count]) |node| {
                self.allocator.destroy(node);
            }
            self.allocator.free(self.nodes);
            self.nodes = &.{};
            self.allocated_count.store(0, .release);
            self.local_free = null;
            self.free_list.store(null, .release);
        }

        pub fn allocatedCount(self: *const Self) usize {
            return self.allocated_count.load(.acquire);
        }

        pub fn droppedCount(self: *const Self) usize {
            return self.dropped_count.load(.monotonic);
        }

        pub fn acquire(self: *Self) ?*Node {
            if (self.popFree()) |node| return node;

            const allocated_count = self.allocated_count.load(.acquire);
            if (allocated_count >= self.nodes.len) return null;

            const node = self.allocator.create(Node) catch return null;
            @field(node, next_field_name) = null;
            self.nodes[allocated_count] = node;
            self.allocated_count.store(allocated_count + 1, .release);
            return node;
        }

        fn popFree(self: *Self) ?*Node {
            // Only acquire's owner consumes the list. Detach all remote returns together.
            const node = self.local_free orelse self.free_list.swap(null, .acquire) orelse return null;
            self.local_free = @field(node, next_field_name);
            @field(node, next_field_name) = null;
            return node;
        }

        /// Only the socket owner may return a buffer without synchronization.
        pub fn releaseLocal(self: *Self, buffer: *Node) void {
            @field(buffer, next_field_name) = self.local_free;
            self.local_free = buffer;
        }

        pub fn release(self: *Self, buffer: *Node) void {
            self.releaseList(buffer, buffer);
        }

        pub fn releaseList(self: *Self, first: *Node, last: *Node) void {
            while (true) {
                const head = self.free_list.load(.acquire);
                @field(last, next_field_name) = head;
                if (self.free_list.cmpxchgWeak(head, first, .acq_rel, .acquire) == null) return;
            }
        }
    };
}
