// Shared bounded storage for sparse remote QUIC stream ID history.
const std = @import("std");
const Tree = std.Treap(u64, std.math.order);
const Range = struct {
    node: Tree.Node = undefined,
    end: u64 = 0,
    free_next: ?*Range = null,
};

pub const Snapshot = struct { capacity: usize, used: usize, rejected: u64 };

pub const Storage = struct {
    allocator: std.mem.Allocator,
    ranges: []Range,
    free: ?*Range,
    used: usize = 0,
    rejected: u64 = 0,
    mutex: std.Io.Mutex = .init,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Storage {
        if (capacity == 0) return error.InvalidCapacity;
        const ranges = try allocator.alloc(Range, capacity);
        for (ranges, 0..) |*range, i| range.free_next = if (i + 1 < capacity) &ranges[i + 1] else null;
        return .{ .allocator = allocator, .ranges = ranges, .free = &ranges[0] };
    }

    pub fn deinit(self: *Storage) void {
        std.debug.assert(self.used == 0);
        self.allocator.free(self.ranges);
        self.* = undefined;
    }

    fn acquire(self: *Storage) !*Range {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        const range = self.free orelse {
            self.rejected += 1;
            return error.CapacityExceeded;
        };
        self.free = range.free_next;
        self.used += 1;
        return range;
    }

    fn release(self: *Storage, range: *Range) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        range.free_next = self.free;
        self.free = range;
        self.used -= 1;
    }

    pub fn snapshot(self: *Storage) Snapshot {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        return .{ .capacity = self.ranges.len, .used = self.used, .rejected = self.rejected };
    }
};

pub const Index = struct {
    storage: *Storage,
    tree: Tree = .{},
    next: u64 = 0,

    pub fn init(storage: *Storage) Index {
        return .{ .storage = storage };
    }

    // Contiguous IDs collapse into next; only disjoint opened intervals need slots.
    pub fn open(self: *Index, id: u64) !void {
        if (id < self.next) return;
        if (id == self.next) {
            self.next += 1;
            if (self.tree.getMin()) |first| {
                if (first.key == self.next) {
                    const range: *Range = @fieldParentPtr("node", first);
                    self.next = range.end;
                    self.releaseRange(range);
                }
            }
            return;
        }

        var left: ?*Range = null;
        var right: ?*Range = null;
        var current = self.tree.root;
        while (current) |node| {
            const range: *Range = @fieldParentPtr("node", node);
            if (id < node.key) {
                right = range;
                current = node.children[0];
            } else {
                left = range;
                current = node.children[1];
            }
        }
        if (left) |range| {
            if (id < range.end) return;
            if (id == range.end) {
                range.end += 1;
                if (right) |following| {
                    if (following.node.key == range.end) {
                        range.end = following.end;
                        self.releaseRange(following);
                    }
                }
                return;
            }
        }
        if (right) |range| {
            if (range.node.key == id + 1) {
                var old = self.tree.getEntryForExisting(&range.node);
                old.set(null);
                var entry = self.tree.getEntryFor(id);
                entry.set(&range.node);
                return;
            }
        }
        const range = try self.storage.acquire();
        range.end = id + 1;
        var entry = self.tree.getEntryFor(id);
        entry.set(&range.node);
    }

    fn releaseRange(self: *Index, range: *Range) void {
        var entry = self.tree.getEntryForExisting(&range.node);
        entry.set(null);
        self.storage.release(range);
    }

    pub fn deinit(self: *Index) void {
        while (self.tree.root) |node| self.releaseRange(@fieldParentPtr("node", node));
    }
};
