// Shared mailbox storage retains bounded delivery across skewed owners and late publishers.
const std = @import("std");
const wizdns = @import("wizdns");
const Box = wizdns.runtime.owner_mailbox.Mailbox(u32, u32, u32, void);
const Waker = struct {
    pub fn wake(_: *@This()) !void {}
};

fn finish(box: *Box, ticket: Box.Ticket, waker: *Waker) !void {
    try std.testing.expect((try box.complete(ticket, 7, waker)) == .published);
    var batch: [3]Box.Message = undefined;
    _ = box.drainTo(&batch);
    try box.release(ticket);
}

test "shared mailbox storage allows one of eight owners to use the full capacity" {
    var storage = try Box.Storage.init(std.testing.allocator, 512);
    defer storage.deinit();
    var owners: [8]Box = undefined;
    var waker: Waker = .{};
    for (&owners) |*box| box.* = try Box.initShared(&storage, try wizdns.runtime.owner_mailbox.nextIncarnation());
    defer for (&owners) |*box| {
        box.requestStop(&waker) catch unreachable;
        box.deinit();
    };
    var tickets: [512]Box.Ticket = undefined;
    for (&tickets, 0..) |*ticket, i| ticket.* = (try owners[7].submit(@intCast(i), &waker)).ticket;
    for (&owners) |*box| try std.testing.expectError(error.CapacityExceeded, box.reserveReceiver());
    var batch: [512]Box.Message = undefined;
    try std.testing.expectEqual(512, owners[7].drainTo(&batch));
    for (tickets) |ticket| {
        try std.testing.expect((try owners[7].complete(ticket, 8, &waker)) == .published);
    }
    try std.testing.expectEqual(512, owners[7].drainTo(&batch));
    for (tickets) |ticket| try owners[7].release(ticket);
    for (&owners, 0..) |*box, i| {
        const ticket = (try box.submit(@intCast(i), &waker)).ticket;
        try finish(box, ticket, &waker);
    }
}

test "shared mailbox storage keeps owner FIFO and stop independent and rejects cross-owner tickets" {
    var storage = try Box.Storage.init(std.testing.allocator, 2);
    defer storage.deinit();
    var a = try Box.initShared(&storage, try wizdns.runtime.owner_mailbox.nextIncarnation());
    defer a.deinit();
    var b = try Box.initShared(&storage, try wizdns.runtime.owner_mailbox.nextIncarnation());
    defer b.deinit();
    var waker: Waker = .{};
    const first = try a.submit(11, &waker);
    var late = try a.retainReceiver(first.ticket);
    defer late.deinit();
    const other = try b.submit(22, &waker);
    try a.requestStop(&waker);
    try std.testing.expect((try a.cancel(first.ticket, 33, &waker)) == .published);
    try std.testing.expect((try b.complete(first.ticket, 0, &waker)) == .ignored);
    var one: [1]Box.Message = undefined;
    try std.testing.expectEqual(1, b.drainTo(&one));
    try std.testing.expectEqual(22, one[0].payload.submit);
    try finish(&b, other.ticket, &waker);
    try std.testing.expect((try a.complete(first.ticket, 44, &waker)) == .published);
    const expected = [_]u32{ 11, 33, 44 };
    for (expected) |value| {
        try std.testing.expectEqual(1, a.drainTo(&one));
        const actual = switch (one[0].payload) {
            .submit => |v| v,
            .cancel => |v| v,
            .terminal => |v| v,
        };
        try std.testing.expectEqual(value, actual);
    }
    try a.release(first.ticket);
    const replacement = try b.submit(55, &waker);
    try std.testing.expectEqual(first.ticket.slot, replacement.ticket.slot);
    try std.testing.expect((try late.complete(66, &waker)) == .ignored);
    try finish(&b, replacement.ticket, &waker);
    try b.requestStop(&waker);
}
