// Allocation-free deadlines embedded in stable owner records.
const std = @import("std");

pub fn Node(comptime Owner: type) type {
    return struct {
        deadline_ns: u64 = 0,
        seq: u64 = 0,
        child: ?*Owner = null,
        prev: ?*Owner = null,
        next: ?*Owner = null,
        queued: bool = false,
    };
}

/// Owners embed deadline_link: Node(Owner) and stay at a stable address until removed.
/// Remove a record before transferring it to another queue or freeing it.
/// This two-pass pairing heap keeps no storage beyond the owners themselves.
pub fn Queue(comptime Owner: type) type {
    return struct {
        const Self = @This();
        root: ?*Owner = null,
        count: usize = 0,

        pub fn len(self: *const Self) usize {
            return self.count;
        }

        pub fn peek(self: *const Self) ?*Owner {
            return self.root;
        }

        pub fn upsert(self: *Self, owner: *Owner, deadline_ns: u64, seq: u64) void {
            self.remove(owner);
            owner.deadline_link = .{ .deadline_ns = deadline_ns, .seq = seq, .queued = true };
            self.root = meld(self.root, owner);
            self.count += 1;
        }

        pub fn remove(self: *Self, owner: *Owner) void {
            const node = &owner.deadline_link;
            if (!node.queued) return;
            if (self.root == owner) {
                self.root = mergeChildren(node.child);
            } else {
                const prev = node.prev.?;
                if (prev.deadline_link.child == owner) prev.deadline_link.child = node.next else prev.deadline_link.next = node.next;
                if (node.next) |next| next.deadline_link.prev = prev;
                self.root = meld(self.root, mergeChildren(node.child));
            }
            node.* = .{};
            self.count -= 1;
        }

        pub fn pop(self: *Self) ?*Owner {
            const owner = self.root orelse return null;
            self.remove(owner);
            return owner;
        }

        pub fn clear(self: *Self) void {
            var next = self.root;
            self.* = .{};
            // Each child list is spliced once, so clearing remains linear without a stack.
            while (next) |owner| {
                const node = &owner.deadline_link;
                next = node.next;
                if (node.child) |child| {
                    var tail = child;
                    while (tail.deadline_link.next) |sibling| tail = sibling;
                    tail.deadline_link.next = next;
                    next = child;
                }
                node.* = .{};
            }
        }

        fn less(lhs: *const Owner, rhs: *const Owner) bool {
            const a = lhs.deadline_link;
            const b = rhs.deadline_link;
            return if (a.deadline_ns != b.deadline_ns) a.deadline_ns < b.deadline_ns else a.seq < b.seq;
        }

        fn meld(first: ?*Owner, second: ?*Owner) ?*Owner {
            const a = first orelse return second;
            const b = second orelse return first;
            const parent, const child = if (less(b, a)) .{ b, a } else .{ a, b };
            std.debug.assert(parent.deadline_link.prev == null and parent.deadline_link.next == null);
            std.debug.assert(child.deadline_link.prev == null and child.deadline_link.next == null);
            child.deadline_link.prev = parent;
            child.deadline_link.next = parent.deadline_link.child;
            if (parent.deadline_link.child) |old| old.deadline_link.prev = child;
            parent.deadline_link.child = child;
            return parent;
        }

        fn mergeChildren(first: ?*Owner) ?*Owner {
            var next = first;
            var pairs: ?*Owner = null;
            // Pair left to right, then merge right to left without a temporary stack.
            while (next) |a| {
                const b = a.deadline_link.next;
                a.deadline_link.prev = null;
                a.deadline_link.next = null;
                const pair = if (b) |right| blk: {
                    next = right.deadline_link.next;
                    right.deadline_link.prev = null;
                    right.deadline_link.next = null;
                    break :blk meld(a, right).?;
                } else blk: {
                    next = null;
                    break :blk a;
                };
                pair.deadline_link.prev = pairs;
                pairs = pair;
            }
            var root: ?*Owner = null;
            while (pairs) |pair| {
                pairs = pair.deadline_link.prev;
                pair.deadline_link.prev = null;
                root = meld(pair, root);
            }
            return root;
        }
    };
}
