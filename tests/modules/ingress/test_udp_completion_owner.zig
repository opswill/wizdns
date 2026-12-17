// UDP upstream completion ownership across continuation, slot reuse and shutdown.
const std = @import("std");
const wizdns = @import("wizdns");
const UpstreamCompletion = wizdns.upstream.async_operation.UpstreamCompletion;
const Mailbox = wizdns.runtime.owner_mailbox.Mailbox(noreturn, noreturn, struct {
    generation: u64,
    completion: UpstreamCompletion,
}, void);
const Waker = struct {
    calls: usize = 0,
    pub fn wake(self: *@This()) !void {
        self.calls += 1;
    }
};

fn response(bytes: []const u8) !UpstreamCompletion {
    return .{ .ok = .{
        .body = .allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, bytes)),
        .effective_rcode = 0,
    } };
}

test "UDP completion: continuation reuses capacity while old receiver cannot overwrite next leg" {
    var mailbox = try Mailbox.init(std.testing.allocator, 1, try wizdns.runtime.owner_mailbox.nextIncarnation());
    var waker: Waker = .{};
    defer mailbox.deinit();
    defer mailbox.requestStop(&waker) catch unreachable;
    var first = try mailbox.reserveReceiver();
    defer first.deinit();
    var late = try first.retain();
    defer late.deinit();
    try std.testing.expectError(error.CapacityExceeded, mailbox.reserveReceiver());
    const result = try first.complete(.{ .generation = 11, .completion = try response("first") }, &waker);
    try std.testing.expect(result == .published);
    first.deinit();
    var batch: [1]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), mailbox.drainTo(&batch));
    try std.testing.expectEqual(@as(u64, 11), batch[0].payload.terminal.generation);
    try std.testing.expectEqualStrings("first", batch[0].payload.terminal.completion.ok.body.slice());
    batch[0].payload.terminal.completion.deinit();
    try mailbox.release(batch[0].ticket);

    var second = try mailbox.reserveReceiver();
    defer second.deinit();
    try std.testing.expectEqual(first.ticket.slot, second.ticket.slot);
    try std.testing.expect(first.ticket.generation != second.ticket.generation);
    var rejected = try response("stale");
    defer rejected.deinit();
    try std.testing.expect(try late.complete(.{ .generation = 11, .completion = rejected }, &waker) == .ignored);
    try std.testing.expectEqualStrings("stale", rejected.ok.body.slice());
    try std.testing.expectEqual(@as(usize, 1), waker.calls);
    try std.testing.expect(try second.complete(.{ .generation = 12, .completion = .canceled }, &waker) == .published);
    second.deinit();
    try std.testing.expectEqual(@as(usize, 1), mailbox.drainTo(&batch));
    try std.testing.expectEqual(@as(u64, 12), batch[0].payload.terminal.generation);
    try std.testing.expect(batch[0].payload.terminal.completion == .canceled);
    try mailbox.release(batch[0].ticket);
    try std.testing.expectEqual(@as(usize, 0), mailbox.state().live);
}

test "UDP completion: stop rejects new legs but drains retained bodies and canceled packets" {
    var mailbox = try Mailbox.init(std.testing.allocator, 2, try wizdns.runtime.owner_mailbox.nextIncarnation());
    defer mailbox.deinit();
    var waker: Waker = .{};
    var receivers = [_]Mailbox.Receiver{ try mailbox.reserveReceiver(), try mailbox.reserveReceiver() };
    defer for (&receivers) |*receiver| receiver.deinit();
    try mailbox.requestStop(&waker);
    try std.testing.expectError(error.Stopping, mailbox.reserveReceiver());
    try std.testing.expect(try receivers[0].complete(.{ .generation = 1, .completion = try response("late response") }, &waker) == .published);
    try std.testing.expect(try receivers[1].complete(.{ .generation = 2, .completion = .canceled }, &waker) == .published);
    for (&receivers) |*receiver| receiver.deinit();
    var batch: [1]Mailbox.Message = undefined;
    for (1..3) |generation| {
        try std.testing.expectEqual(@as(usize, 1), mailbox.drainTo(&batch));
        try std.testing.expectEqual(@as(u64, @intCast(generation)), batch[0].payload.terminal.generation);
        batch[0].payload.terminal.completion.deinit();
        try mailbox.release(batch[0].ticket);
    }
    try std.testing.expectEqual(@as(usize, 0), mailbox.state().live);
    try std.testing.expectEqual(@as(usize, 0), mailbox.state().pending);
}
