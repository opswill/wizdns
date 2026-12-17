// Owner-local pointer liveness trees backed by shared bounded stable nodes.
const std = @import("std");
const Tree = std.Treap(usize, std.math.order);
const Slot = struct { node: Tree.Node = undefined, next: ?*Slot };

pub const Storage = struct {
    allocator: std.mem.Allocator,
    slots: []Slot,
    free: ?*Slot = null,
    used: usize = 0,
    mutex: std.Io.Mutex = .init,

    pub fn create(allocator: std.mem.Allocator, capacity: usize) !*Storage {
        const self = try allocator.create(Storage);
        errdefer allocator.destroy(self);
        const slots = try allocator.alloc(Slot, capacity);
        self.* = .{ .allocator = allocator, .slots = slots };
        for (slots) |*slot| {
            slot.next = self.free;
            self.free = slot;
        }
        return self;
    }

    /// All owners have stopped after returning every liveness node.
    pub fn destroy(self: *Storage) void {
        std.debug.assert(self.used == 0);
        const allocator = self.allocator;
        allocator.free(self.slots);
        allocator.destroy(self);
    }

    fn take(self: *Storage) !*Tree.Node {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        const slot = self.free orelse return error.CapacityExceeded;
        self.free = slot.next;
        self.used += 1;
        return &slot.node;
    }

    fn put(self: *Storage, node: *Tree.Node) void {
        const slot: *Slot = @fieldParentPtr("node", node);
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        slot.next = self.free;
        self.free = slot;
        self.used -= 1;
    }
};

/// Only the owning loop accesses the tree; shared synchronization is limited to node transfer.
pub const Index = struct {
    storage: *Storage,
    tree: Tree = .{},

    pub fn initShared(storage: *Storage) Index {
        return .{ .storage = storage };
    }

    pub fn add(self: *Index, conn: *const anyopaque) !void {
        var entry = self.tree.getEntryFor(@intFromPtr(conn));
        std.debug.assert(entry.node == null);
        entry.set(try self.storage.take());
    }

    pub fn remove(self: *Index, conn: *const anyopaque) bool {
        var entry = self.tree.getEntryFor(@intFromPtr(conn));
        const node = entry.node orelse return false;
        entry.set(null);
        self.storage.put(node);
        return true;
    }

    pub fn contains(self: *Index, conn: *const anyopaque) bool {
        return self.tree.getEntryFor(@intFromPtr(conn)).node != null;
    }
};
