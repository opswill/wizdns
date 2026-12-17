// Ingress doh http1 pending queue tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const pending_queue = ti.ingress.doh.h1_pending_queue;

const Node = struct {
    id: u8,
};

test "ingress.doh.http1.pending_queue: preserves FIFO order and removes middle entry" {
    const allocator = std.testing.allocator;
    var queue: pending_queue.HeadQueue(*Node) = .{};
    defer queue.deinit(allocator);

    var one: Node = .{ .id = 1 };
    var two: Node = .{ .id = 2 };
    var three: Node = .{ .id = 3 };
    var four: Node = .{ .id = 4 };

    try queue.append(allocator, &one);
    try queue.append(allocator, &two);
    try queue.append(allocator, &three);

    try std.testing.expectEqual(@as(usize, 3), queue.count());
    try std.testing.expect(queue.peek().? == &one);

    try std.testing.expect(queue.popHead().? == &one);
    try std.testing.expectEqual(@as(usize, 2), queue.count());
    try std.testing.expect(queue.peek().? == &two);

    try std.testing.expect(queue.remove(&two));
    try std.testing.expectEqual(@as(usize, 1), queue.count());
    try std.testing.expect(queue.peek().? == &three);

    try queue.append(allocator, &four);
    try std.testing.expect(queue.popHead().? == &three);
    try std.testing.expect(queue.popHead().? == &four);

    try std.testing.expectEqual(@as(usize, 0), queue.count());
    try std.testing.expectEqual(@as(usize, 0), queue.headOffset());
    try std.testing.expect(queue.peek() == null);
}

test "ingress.doh.http1.pending_queue: pop tail ignores consumed prefix" {
    const allocator = std.testing.allocator;
    var queue: pending_queue.HeadQueue(*Node) = .{};
    defer queue.deinit(allocator);

    var one: Node = .{ .id = 1 };
    var two: Node = .{ .id = 2 };
    var three: Node = .{ .id = 3 };

    try queue.append(allocator, &one);
    try queue.append(allocator, &two);
    try queue.append(allocator, &three);

    try std.testing.expect(queue.popHead().? == &one);
    try std.testing.expect(queue.popTail().? == &three);
    try std.testing.expect(queue.popTail().? == &two);
    try std.testing.expect(queue.popTail() == null);
    try std.testing.expectEqual(@as(usize, 0), queue.count());
}

test "ingress.doh.http1.pending_queue: head pops compact only after consuming half" {
    const allocator = std.testing.allocator;
    var queue: pending_queue.HeadQueue(u8) = .{};
    defer queue.deinit(allocator);

    for (0..4) |value| try queue.append(allocator, @intCast(value));

    try std.testing.expectEqual(@as(u8, 0), queue.popHead().?);
    try std.testing.expectEqual(@as(usize, 1), queue.headOffset());
    try std.testing.expectEqual(@as(usize, 4), queue.items.items.len);

    try std.testing.expectEqual(@as(u8, 1), queue.popHead().?);
    try std.testing.expectEqual(@as(usize, 0), queue.headOffset());
    try std.testing.expectEqualSlices(u8, &.{ 2, 3 }, queue.items.items);
}
