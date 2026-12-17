// Retained mailbox receivers protect delayed delivery, shutdown and owner incarnation.
const std = @import("std");
const wizdns = @import("wizdns");
const Body = wizdns.runtime.response_body.ResponseBody;
const Mailbox = wizdns.runtime.owner_mailbox.Mailbox(u32, u32, Body, void);
const Waker = struct {
    calls: usize = 0,
    fail: bool = false,
    pub fn wake(self: *@This()) !void {
        self.calls += 1;
        if (self.fail) return error.InjectedWakeFailure;
    }
};

fn finish(box: *Mailbox, ticket: Mailbox.Ticket) !void {
    var output: [3]Mailbox.Message = undefined;
    for (output[0..box.drainTo(&output)]) |*message| {
        if (message.payload == .terminal) message.payload.terminal.deinit();
    }
    try box.release(ticket);
}

test "mailbox receiver: stop permits retained delivery without allocating and preserves wake ownership" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var box = try Mailbox.init(failing.allocator(), 1, 17);
    defer box.deinit();
    failing.fail_index = failing.alloc_index;
    var waker: Waker = .{};
    const submitted = try box.submit(1, &waker);
    var receiver = try box.retainReceiver(submitted.ticket);
    defer receiver.deinit();
    try box.requestStop(&waker);
    try std.testing.expectError(error.Stopping, box.retainReceiver(submitted.ticket));
    try std.testing.expect((try receiver.cancel(2, &waker)) == .published);
    var body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "response"));
    defer body.deinit();
    var drained: [2]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&drained));
    waker.fail = true;
    const result = try receiver.complete(body, &waker);
    try std.testing.expectEqual(error.InjectedWakeFailure, result.published.?);
    _ = Body.moveFrom(&body);
    var duplicate = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "late"));
    defer duplicate.deinit();
    try std.testing.expect((try receiver.complete(duplicate, &waker)) == .ignored);
    try std.testing.expectEqualStrings("late", duplicate.slice());
    try finish(&box, submitted.ticket);
    try std.testing.expectEqual(@as(usize, 1), box.publishers.users());
    receiver.deinit();
    receiver.deinit();
    try std.testing.expectError(error.ReceiverReleased, receiver.complete(duplicate, &waker));
    try std.testing.expectError(error.ReceiverReleased, receiver.cancel(3, &waker));
    try std.testing.expect(!failing.has_induced_failure);
}

test "mailbox receiver: late delivery cannot target reused slot or rebuilt owner" {
    try std.testing.expectError(error.InvalidIncarnation, Mailbox.init(std.testing.allocator, 1, 0));
    var box = try Mailbox.init(std.testing.allocator, 1, 21);
    var initialized = true;
    defer if (initialized) box.deinit();
    var waker: Waker = .{};
    const first = try box.submit(1, &waker);
    var receiver = try box.retainReceiver(first.ticket);
    defer receiver.deinit();
    _ = try box.complete(first.ticket, .empty, &waker);
    try std.testing.expectError(error.OperationCompleted, box.retainReceiver(first.ticket));
    try finish(&box, first.ticket);
    const second = try box.submit(2, &waker);
    try std.testing.expectEqual(first.ticket.slot, second.ticket.slot);
    try std.testing.expect((try receiver.complete(.empty, &waker)) == .ignored);
    try std.testing.expectError(error.StaleTicket, box.retainReceiver(first.ticket));
    receiver.deinit();
    _ = try box.complete(second.ticket, .empty, &waker);
    try finish(&box, second.ticket);
    try box.requestStop(&waker);
    box.deinit();
    initialized = false;
    box = try Mailbox.init(std.testing.allocator, 1, 22);
    initialized = true;
    const rebuilt = try box.submit(3, &waker);
    try std.testing.expectEqual(first.ticket.slot, rebuilt.ticket.slot);
    try std.testing.expectEqual(first.ticket.generation, rebuilt.ticket.generation);
    try std.testing.expect((try box.complete(first.ticket, .empty, &waker)) == .ignored);
    try std.testing.expect((try box.cancel(first.ticket, 4, &waker)) == .ignored);
    try std.testing.expectError(error.StaleTicket, box.release(first.ticket));
    _ = try box.complete(rebuilt.ticket, .empty, &waker);
    try finish(&box, rebuilt.ticket);
    try box.requestStop(&waker);
}

test "mailbox receiver: destruction waits for delayed result rejection and body cleanup" {
    const Shutdown = struct {
        box: *Mailbox,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.box.deinit();
            self.done.store(true, .release);
        }
    };
    var box = try Mailbox.init(std.testing.allocator, 1, 31);
    var locally_owned = true;
    defer if (locally_owned) box.deinit();
    var waker: Waker = .{};
    const submitted = try box.submit(1, &waker);
    var receiver = try box.retainReceiver(submitted.ticket);
    defer receiver.deinit();
    _ = try box.complete(submitted.ticket, .empty, &waker);
    try finish(&box, submitted.ticket);
    try box.requestStop(&waker);
    var shutdown: Shutdown = .{ .box = &box };
    const thread = try std.Thread.spawn(.{}, Shutdown.run, .{&shutdown});
    locally_owned = false;
    defer {
        receiver.deinit();
        thread.join();
    }
    const deadline = wizdns.platform.compat.time.monotonicNs() + std.time.ns_per_s;
    while (!box.publishers.isClosed()) {
        if (wizdns.platform.compat.time.monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(!shutdown.done.load(.acquire));
    var allocator = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var late = Body.allocatorOwned(allocator.allocator(), try allocator.allocator().dupe(u8, "late"));
    defer late.deinit();
    try std.testing.expect((try receiver.complete(late, &waker)) == .ignored);
    try std.testing.expectEqual(@as(usize, 0), allocator.freed_bytes);
    late.deinit();
    try std.testing.expectEqual(@as(usize, 4), allocator.freed_bytes);
    try std.testing.expect(!shutdown.done.load(.acquire));
}

test "mailbox receiver: retained children can finish after admission and parent close" {
    var box = try Mailbox.init(std.testing.allocator, 1, 41);
    defer box.deinit();
    var waker: Waker = .{};
    const submitted = try box.submit(1, &waker);
    var parent = try box.retainReceiver(submitted.ticket);
    defer parent.deinit();
    try box.requestStop(&waker);
    var canceler = try parent.retain();
    defer canceler.deinit();
    var completer = try parent.retain();
    defer completer.deinit();
    parent.deinit();
    try std.testing.expectError(error.ReceiverReleased, parent.retain());
    try std.testing.expect((try canceler.cancel(2, &waker)) == .published);
    try std.testing.expect((try completer.complete(.empty, &waker)) == .published);
    try std.testing.expect((try canceler.cancel(3, &waker)) == .ignored);
    try finish(&box, submitted.ticket);
    try std.testing.expectEqual(@as(usize, 2), box.publishers.users());
}

test "owner mailbox local reservation rolls back only before publication" {
    var box = try Mailbox.init(std.testing.allocator, 1, try wizdns.runtime.owner_mailbox.nextIncarnation());
    defer box.deinit();
    var waker: Waker = .{};
    var receiver = try box.reserveReceiver();
    defer receiver.deinit();
    const abandoned = receiver.ticket;
    try std.testing.expectEqual(@as(usize, 0), box.state().pending);
    try std.testing.expectError(error.CapacityExceeded, box.reserveReceiver());
    receiver.deinit();
    try box.abandon(abandoned);
    receiver = try box.reserveReceiver();
    try std.testing.expect(receiver.ticket.generation != abandoned.generation);
    try std.testing.expectError(error.StaleTicket, box.abandon(abandoned));
    const ticket = receiver.ticket;
    _ = try receiver.cancel(1, &waker);
    try std.testing.expectError(error.OperationPending, box.abandon(ticket));
    _ = try receiver.complete(.empty, &waker);
    receiver.deinit();
    var output: [3]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&output));
    try std.testing.expectError(error.OperationPending, box.abandon(ticket));
    try box.release(ticket);
    const submitted = try box.submit(3, &waker);
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&output));
    try std.testing.expectError(error.OperationPending, box.abandon(submitted.ticket));
    _ = try box.complete(submitted.ticket, .empty, &waker);
    _ = box.drainTo(&output);
    try box.release(submitted.ticket);
    try box.requestStop(&waker);
    try std.testing.expectError(error.Stopping, box.reserveReceiver());
}

test "owner mailbox destination incarnations cannot alias replacement storage" {
    const first = try wizdns.runtime.owner_mailbox.nextIncarnation();
    const second = try wizdns.runtime.owner_mailbox.nextIncarnation();
    try std.testing.expect(first != 0 and second > first);
}

test "mailbox capacity follows supported categories without weakening terminal reservations" {
    inline for (.{ false, true }) |has_submit| {
        inline for (.{ false, true }) |has_cancel| {
            const Box = wizdns.runtime.owner_mailbox.Mailbox(if (has_submit) u32 else noreturn, if (has_cancel) u32 else noreturn, u32, void);
            var box = try Box.init(std.testing.allocator, 2, try wizdns.runtime.owner_mailbox.nextIncarnation());
            defer box.deinit();
            var waker: Waker = .{};
            var receivers: [2]Box.Receiver = undefined;
            var initialized: usize = 0;
            defer for (receivers[0..initialized]) |*receiver| receiver.deinit();
            for (&receivers, 0..) |*receiver, index| {
                receiver.* = if (has_submit) try box.retainReceiver((try box.submit(@intCast(index), &waker)).ticket) else try box.reserveReceiver();
                initialized += 1;
            }
            const categories: usize = 1 + @as(usize, @intFromBool(has_submit)) + @as(usize, @intFromBool(has_cancel));
            try std.testing.expectEqual(2 * categories, box.queueStats().max_len);
            try std.testing.expectError(error.CapacityExceeded, box.reserveReceiver());
            try box.requestStop(&waker);
            for (&receivers, 0..) |*receiver, index| {
                if (has_cancel) try std.testing.expect((try receiver.cancel(7, &waker)) == .published);
                try std.testing.expect((try receiver.complete(@intCast(index), &waker)) == .published);
            }
            try std.testing.expectEqual(2 * categories, box.state().pending);
            var batch: [6]Box.Message = undefined;
            try std.testing.expectEqual(2 * categories, box.drainTo(&batch));
            for (&receivers) |*receiver| {
                try box.release(receiver.ticket);
                receiver.deinit();
            }
            try std.testing.expectEqual(@as(usize, 0), box.state().live);
        }
    }
}

test "owner mailbox: direct owner completion retains submit and cancel capacity until cleanup" {
    const Box = wizdns.runtime.owner_mailbox.Mailbox(u32, u32, noreturn, void);
    const Wake = struct {
        calls: usize = 0,
        pub fn wake(self: *@This()) !void {
            self.calls += 1;
        }
    };
    var wake: Wake = .{};
    var box = try Box.init(std.testing.allocator, 1, 871);
    defer box.deinit();
    var first = try box.submitReceiver(7, &wake);
    defer first.receiver.deinit();
    const old_ticket = first.receiver.ticket;
    try std.testing.expectError(error.OperationPending, box.release(old_ticket));
    try std.testing.expectError(error.CapacityExceeded, box.submitReceiver(8, &wake));
    try std.testing.expectEqual(@as(usize, 1), box.publishers.users());
    try box.requestStop(&wake);
    try std.testing.expectEqual(.published, std.meta.activeTag(try first.receiver.cancel(7, &wake)));
    try std.testing.expectEqual(.ignored, std.meta.activeTag(try first.receiver.cancel(7, &wake)));
    var messages: [1]Box.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try std.testing.expectEqual(@as(u32, 7), messages[0].payload.submit);
    try std.testing.expectError(error.OperationPending, box.release(old_ticket));
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try std.testing.expectEqual(@as(u32, 7), messages[0].payload.cancel);
    // Domain cleanup has completed; the publisher may still be finishing its wake.
    try box.release(old_ticket);
    try std.testing.expectEqual(@as(usize, 1), box.publishers.users());
    try std.testing.expectEqual(.ignored, std.meta.activeTag(try first.receiver.cancel(9, &wake)));
    first.receiver.deinit();
    try std.testing.expectEqual(@as(usize, 0), box.publishers.users());
    try std.testing.expectError(error.Stopping, box.submitReceiver(9, &wake));
}

test "owner mailbox: atomic retained submit transfers ownership on wake failure and rejects stale generation" {
    const Box = wizdns.runtime.owner_mailbox.Mailbox(u32, noreturn, noreturn, void);
    const Wake = struct {
        fail: bool = true,
        pub fn wake(self: *@This()) !void {
            if (self.fail) return error.InjectedWakeFailure;
        }
    };
    var wake: Wake = .{};
    var box = try Box.init(std.testing.allocator, 1, 872);
    defer box.deinit();
    var first = try box.submitReceiver(1, &wake);
    defer first.receiver.deinit();
    try std.testing.expectEqual(error.InjectedWakeFailure, first.wake_error.?);
    const old_ticket = first.receiver.ticket;
    var messages: [1]Box.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try box.release(old_ticket);
    first.receiver.deinit();
    wake.fail = false;
    var second = try box.submitReceiver(2, &wake);
    defer second.receiver.deinit();
    try std.testing.expect(second.receiver.ticket.generation != old_ticket.generation);
    try std.testing.expectError(error.StaleTicket, box.release(old_ticket));
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try std.testing.expectEqual(@as(u32, 2), messages[0].payload.submit);
    try box.release(second.receiver.ticket);
    second.receiver.deinit();
    try box.requestStop(&wake);
}
