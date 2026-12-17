// HTTP/1 incoming queue consumption respects reserved storage and per-turn budgets under OOM.
const std = @import("std");
const wizdns = @import("wizdns");
const work = wizdns.internals.ingress.doh.h1_poller_work;
const Queue = wizdns.runtime.queue.ResultQueue(u32);
const Loop = struct {
    incoming: Queue,
    incoming_drain: std.ArrayList(u32),
    seen: [7]bool = @splat(false),
    count: usize = 0,
    pub fn init(_: *Loop, value: u32) !u32 {
        return value;
    }
    pub fn append(self: *Loop, value: u32) !void {
        try std.testing.expect(!self.seen[value]);
        self.seen[value] = true;
        self.count += 1;
    }
    pub fn close(_: u32) void {
        unreachable;
    }
};

test "ingress HTTP1: incoming budget smaller and larger than reserved storage makes bounded progress" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var loop: Loop = .{
        .incoming = try Queue.init(allocator, 7),
        .incoming_drain = .empty,
    };
    defer loop.incoming.deinit();
    loop.incoming_drain = try .initCapacity(allocator, 2);
    defer loop.incoming_drain.deinit(allocator);
    for (0..7) |value| try std.testing.expectEqual(.queued, loop.incoming.push(@intCast(value)));
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    work.processIncoming(&loop, 0, Loop.init, Loop.append, Loop.close);
    try std.testing.expectEqual(@as(usize, 7), loop.incoming.len());
    work.processIncoming(&loop, 1, Loop.init, Loop.append, Loop.close);
    try std.testing.expectEqual(@as(usize, 1), loop.count);
    work.processIncoming(&loop, 7, Loop.init, Loop.append, Loop.close);
    try std.testing.expectEqual(@as(usize, 3), loop.count);
    try std.testing.expectEqual(@as(usize, 4), loop.incoming.len());
    while (loop.incoming.len() != 0) work.processIncoming(&loop, 7, Loop.init, Loop.append, Loop.close);
    try std.testing.expectEqual(@as(usize, 7), loop.count);
    for (loop.seen) |seen| try std.testing.expect(seen);
    try std.testing.expect(!failing.has_induced_failure);
}
