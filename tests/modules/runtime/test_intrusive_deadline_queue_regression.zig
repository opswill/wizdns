// Intrusive deadline ordering, arbitrary replacement, clearing and owner transfer.
const std = @import("std");
const deadlines = @import("wizdns").runtime.intrusive_deadline_queue;

const Owner = struct {
    id: usize = 0,
    deadline_link: deadlines.Node(@This()) = .{},
};
const Queue = deadlines.Queue(Owner);

fn minimum(expected: []const ?u64) ?usize {
    var first: ?usize = null;
    for (expected, 0..) |deadline, id| if (deadline) |value| {
        if (first == null or value < expected[first.?].? or (value == expected[first.?].? and id < first.?)) first = id;
    };
    return first;
}

fn check(queue: *const Queue, owners: []Owner, expected: []const ?u64) !void {
    var count: usize = 0;
    for (owners, expected) |*owner, deadline| {
        const node = owner.deadline_link;
        try std.testing.expectEqual(deadline != null, node.queued);
        if (deadline) |value| {
            count += 1;
            try std.testing.expectEqual(value, node.deadline_ns);
            try std.testing.expectEqual(owner.id, node.seq);
            var child = node.child;
            var prev = owner;
            var children: usize = 0;
            while (child) |entry| : (child = entry.deadline_link.next) {
                children += 1;
                try std.testing.expect(children <= owners.len);
                try std.testing.expect(entry.deadline_link.queued);
                try std.testing.expect(entry.deadline_link.prev == prev);
                try std.testing.expect(value < entry.deadline_link.deadline_ns or
                    (value == entry.deadline_link.deadline_ns and owner.id <= entry.id));
                prev = entry;
            }
        } else {
            try std.testing.expect(node.child == null and node.prev == null and node.next == null);
        }
    }
    try std.testing.expectEqual(count, queue.len());
    if (minimum(expected)) |id| {
        const root = queue.peek().?;
        try std.testing.expect(root == &owners[id]);
        try std.testing.expect(root.deadline_link.prev == null and root.deadline_link.next == null);
    } else try std.testing.expect(queue.peek() == null);
}

test "intrusive deadlines: replacements removals equal keys and clear match a reference minimum" {
    var owners: [64]Owner = @splat(.{});
    var expected: [64]?u64 = @splat(null);
    for (&owners, 0..) |*owner, id| owner.id = id;
    var queue: Queue = .{};
    defer queue.clear();
    var state: u64 = 0x9e3779b97f4a7c15;
    for (0..8192) |turn| {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const id: usize = @intCast((state >> 32) % owners.len);
        const key = (state >> 16) % 17;
        switch (state % 5) {
            0, 1 => {
                queue.upsert(&owners[id], key, id);
                expected[id] = key;
            },
            2 => {
                queue.remove(&owners[id]);
                expected[id] = null;
            },
            3 => {
                if (minimum(&expected)) |first| {
                    try std.testing.expect(queue.pop().? == &owners[first]);
                    expected[first] = null;
                } else try std.testing.expect(queue.pop() == null);
            },
            4 => {
                if (turn % 127 == 0) {
                    queue.clear();
                    expected = @splat(null);
                } else {
                    queue.upsert(&owners[id], std.math.maxInt(u64), id);
                    expected[id] = std.math.maxInt(u64);
                }
            },
            else => unreachable,
        }
        try check(&queue, &owners, &expected);
    }
    queue.clear();
    expected = @splat(null);
    try check(&queue, &owners, &expected);
}

test "intrusive deadlines: deep trees and wide child lists clear and drain without recursion" {
    var owners: [8192]Owner = @splat(.{});
    var queue: Queue = .{};
    defer queue.clear();
    for (&owners, 0..) |*owner, id| queue.upsert(owner, @intCast(owners.len - id), id);
    try std.testing.expectEqual(owners.len, queue.len());
    queue.clear();
    for (&owners) |*owner| try std.testing.expect(!owner.deadline_link.queued);
    for (&owners, 0..) |*owner, id| {
        owner.id = id;
        queue.upsert(owner, id / 2, id);
    }
    for (&owners) |*owner| try std.testing.expect(queue.pop().? == owner);
    try std.testing.expectEqual(0, queue.len());
    try std.testing.expect(queue.pop() == null);
}

test "intrusive deadlines: released stable owners transfer between independent queues" {
    var owners: [257]Owner = @splat(.{});
    var first: Queue = .{};
    defer first.clear();
    var second: Queue = .{};
    defer second.clear();
    for (&owners, 0..) |*owner, id| first.upsert(owner, 1, id);
    for (&owners, 0..) |*owner, id| {
        first.remove(owner);
        second.upsert(owner, id, id);
    }
    try std.testing.expectEqual(0, first.len());
    try std.testing.expectEqual(owners.len, second.len());
    for (&owners) |*owner| try std.testing.expect(second.pop().? == owner);
    for (&owners, 0..) |*owner, id| first.upsert(owner, 0, id);
    first.clear();
    for (&owners) |*owner| try std.testing.expect(!owner.deadline_link.queued);
}
