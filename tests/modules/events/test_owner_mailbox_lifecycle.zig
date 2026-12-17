// Owner mailbox reservations, transfer errors, stale tickets, and native wakeup races.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const wizdns = @import("wizdns");
const Mailbox = wizdns.runtime.owner_mailbox.Mailbox(u32, u32, u32, void);
const Waker = struct {
    calls: usize = 0,
    fail: bool = false,
    pub fn wake(self: *@This()) !void {
        self.calls += 1;
        if (self.fail) return error.InjectedWakeFailure;
    }
};

test "owner mailbox: full admission preserves cancel terminal and stop capacity" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var box = try Mailbox.init(failing.allocator(), 2, 1);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    defer box.deinit();
    var waker: Waker = .{};
    const first = try box.submit(10, &waker);
    const second = try box.submit(20, &waker);
    try std.testing.expectError(error.CapacityExceeded, box.submit(30, &waker));
    try std.testing.expectEqual(@as(usize, 1), waker.calls);
    try std.testing.expect((try box.cancel(first.ticket, 11, &waker)) == .published);
    try std.testing.expect((try box.cancel(second.ticket, 21, &waker)) == .published);
    try std.testing.expect((try box.complete(first.ticket, 12, &waker)) == .published);
    try std.testing.expect((try box.complete(second.ticket, 22, &waker)) == .published);
    try std.testing.expectEqual(@as(usize, 6), box.state().pending);
    try box.requestStop(&waker);
    try box.requestStop(&waker);
    try std.testing.expectEqual(@as(usize, 2), waker.calls);
    try std.testing.expect(box.state().stopping);
    try std.testing.expectError(error.Stopping, box.submit(30, &waker));
    try std.testing.expectError(error.OperationPending, box.release(first.ticket));
    var output: [2]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&output));
    try std.testing.expectEqual(@as(u32, 10), output[0].payload.submit);
    try std.testing.expectEqual(@as(u32, 20), output[1].payload.submit);
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&output));
    try std.testing.expectEqual(@as(u32, 11), output[0].payload.cancel);
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&output));
    try std.testing.expectEqual(@as(u32, 12), output[0].payload.terminal);
    try std.testing.expectEqual(@as(u32, 22), output[1].payload.terminal);
    try box.release(first.ticket);
    try box.release(second.ticket);
    try std.testing.expectEqual(@as(usize, 0), box.state().live);
    try std.testing.expect(!failing.has_induced_failure);
}

test "owner mailbox: partial drains preserve FIFO reservations and metrics across ring wrap" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var box = try Mailbox.init(failing.allocator(), 2, 1);
    defer box.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var waker: Waker = .{};
    const first = try box.submit(10, &waker);
    const second = try box.submit(20, &waker);
    _ = try box.cancel(first.ticket, 11, &waker);
    _ = try box.complete(first.ticket, 12, &waker);
    var output: [4]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 3), box.drainTo(output[0..3]));
    try std.testing.expectEqual(@as(u32, 10), output[0].payload.submit);
    try std.testing.expectEqual(@as(u32, 20), output[1].payload.submit);
    try std.testing.expectEqual(@as(u32, 11), output[2].payload.cancel);
    try std.testing.expectError(error.OperationPending, box.release(first.ticket));
    _ = try box.complete(second.ticket, 22, &waker);
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(output[0..1]));
    try std.testing.expectEqual(@as(u32, 12), output[0].payload.terminal);
    try box.release(first.ticket);
    const third = try box.submit(30, &waker);
    _ = try box.cancel(third.ticket, 31, &waker);
    _ = try box.complete(third.ticket, 32, &waker);
    try std.testing.expectEqual(@as(usize, 0), box.drainTo(output[0..0]));
    const stats = box.queueStats();
    try std.testing.expectEqual(@as(usize, 4), stats.depth);
    try std.testing.expectEqual(@as(usize, 4), stats.peak);
    try std.testing.expectEqual(@as(usize, 6), stats.max_len);
    try std.testing.expectEqual(@as(usize, 0), stats.dropped);
    try std.testing.expectEqual(@as(usize, 4), box.drainTo(&output));
    try std.testing.expectEqual(@as(u32, 22), output[0].payload.terminal);
    try std.testing.expectEqual(@as(u32, 30), output[1].payload.submit);
    try std.testing.expectEqual(@as(u32, 31), output[2].payload.cancel);
    try std.testing.expectEqual(@as(u32, 32), output[3].payload.terminal);
    try box.release(second.ticket);
    try box.release(third.ticket);
    try std.testing.expectEqual(@as(usize, 0), box.queueStats().depth);
    try std.testing.expectEqual(@as(u32, 0), box.queueStats().oldest_age_ms);
    try std.testing.expectEqual(@as(usize, 4), box.queueStats().peak);
    try box.requestStop(&waker);
    try std.testing.expect(!failing.has_induced_failure);
}

test "owner mailbox: duplicate and stale controls retain caller ownership" {
    var box = try Mailbox.init(std.testing.allocator, 1, 1);
    defer box.deinit();
    var waker: Waker = .{};
    const first = try box.submit(1, &waker);
    _ = try box.cancel(first.ticket, 2, &waker);
    try std.testing.expect((try box.cancel(first.ticket, 3, &waker)) == .ignored);
    _ = try box.complete(first.ticket, 4, &waker);
    try std.testing.expect((try box.complete(first.ticket, 5, &waker)) == .ignored);
    try std.testing.expect((try box.cancel(first.ticket, 6, &waker)) == .ignored);
    try std.testing.expectEqual(@as(usize, 1), waker.calls);
    var output: [3]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 3), box.drainTo(&output));
    // Capacity stays reserved until the owner finishes the local batch.
    try std.testing.expectError(error.CapacityExceeded, box.submit(7, &waker));
    try box.release(first.ticket);
    const second = try box.submit(8, &waker);
    try std.testing.expectEqual(first.ticket.slot, second.ticket.slot);
    try std.testing.expect(first.ticket.generation != second.ticket.generation);
    try std.testing.expect((try box.complete(first.ticket, 9, &waker)) == .ignored);
    try std.testing.expectError(error.StaleTicket, box.release(first.ticket));
    try box.requestStop(&waker);
    _ = try box.complete(second.ticket, 10, &waker);
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&output));
    try std.testing.expectEqual(@as(u32, 10), output[1].payload.terminal);
    try box.release(second.ticket);
}

test "owner mailbox: wake failure cannot undo published ownership" {
    var box = try Mailbox.init(std.testing.allocator, 1, 1);
    defer box.deinit();
    var waker: Waker = .{ .fail = true };
    const published = try box.submit(42, &waker);
    try std.testing.expectEqual(error.InjectedWakeFailure, published.wake_error.?);
    const terminal = try box.complete(published.ticket, 43, &waker);
    // This queued terminal shares the first notification; its failure is still fatal to the owner.
    try std.testing.expect(terminal.published == null);
    try std.testing.expectError(error.InjectedWakeFailure, box.requestStop(&waker));
    try std.testing.expect(box.state().stopping);
    var output: [3]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&output));
    try std.testing.expectEqual(@as(u32, 42), output[0].payload.submit);
    try std.testing.expectEqual(@as(u32, 43), output[1].payload.terminal);
    try std.testing.expectEqual(@as(usize, 0), box.drainTo(&output));
    try box.release(published.ticket);
}

test "owner mailbox: native wake accompanies publication racing consumer wait" {
    const events = wizdns.platform.compat.events;
    const Producer = struct {
        box: *Mailbox,
        backend: *events.Backend,
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            self.publish() catch |err| {
                self.failure = err;
            };
        }
        fn publish(self: *@This()) !void {
            for (0..64) |i| {
                const item = try self.box.submit(@intCast(i), self.backend);
                if (item.wake_error) |err| return err;
                const result = try self.box.complete(item.ticket, @intCast(i), self.backend);
                if (result.published) |err| return err;
            }
            try self.box.requestStop(self.backend);
        }
    };
    var box = try Mailbox.init(std.testing.allocator, 64, 1);
    defer box.deinit();
    var backend_state = try backend_fixture.initBackend(events.Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    var producer: Producer = .{ .box = &box, .backend = backend };
    const thread = try std.Thread.spawn(.{}, Producer.run, .{&producer});
    var joined = false;
    defer if (!joined) thread.join();
    var submitted: usize = 0;
    var completed: usize = 0;
    var messages: [7]Mailbox.Message = undefined;
    var notifications: [1]events.Event = undefined;
    const deadline = wizdns.platform.compat.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (true) {
        for (messages[0..box.drainTo(&messages)]) |message| switch (message.payload) {
            .submit => submitted += 1,
            .cancel => return error.UnexpectedCancel,
            .terminal => {
                completed += 1;
                try box.release(message.ticket);
            },
        };
        const state = box.state();
        if (state.stopping and state.live == 0) break;
        if (wizdns.platform.compat.time.monotonicNs() >= deadline) return error.Timeout;
        _ = try backend.wait(&notifications, if (state.pending == 0) 100 else 0);
    }
    try std.testing.expectEqual(@as(usize, 64), submitted);
    try std.testing.expectEqual(@as(usize, 64), completed);
    thread.join();
    joined = true;
    if (producer.failure) |err| return err;
}

test "owner mailbox: destruction waits for publisher wake after terminal cleanup" {
    const BlockingWaker = struct {
        entered: std.Io.Event = .unset,
        leave: std.Io.Event = .unset,
        pub fn wake(self: *@This()) !void {
            self.entered.set(std.testing.io);
            self.leave.waitUncancelable(std.testing.io);
        }
    };
    const Producer = struct {
        box: *Mailbox,
        waker: *BlockingWaker,
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            _ = self.box.submit(1, self.waker) catch |err| {
                self.failure = err;
            };
        }
    };
    const Shutdown = struct {
        box: *Mailbox,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.box.deinit();
            self.done.store(true, .release);
        }
    };
    var box = try Mailbox.init(std.testing.allocator, 1, 1);
    var waker: BlockingWaker = .{};
    var producer: Producer = .{ .box = &box, .waker = &waker };
    var shutdown: Shutdown = .{ .box = &box };
    const producer_thread = std.Thread.spawn(.{}, Producer.run, .{&producer}) catch |err| {
        var immediate: Waker = .{};
        box.requestStop(&immediate) catch unreachable;
        box.deinit();
        return err;
    };
    var shutdown_thread: ?std.Thread = null;
    defer {
        waker.leave.set(std.testing.io);
        producer_thread.join();
        if (shutdown_thread) |thread| thread.join() else box.deinit();
    }
    try waker.entered.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
    var messages: [1]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    const ticket = messages[0].ticket;
    var immediate: Waker = .{};
    _ = try box.complete(ticket, 2, &immediate);
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try box.release(ticket);
    try box.requestStop(&immediate);
    try std.testing.expectEqual(@as(usize, 0), box.state().live);
    try std.testing.expectEqual(@as(usize, 1), box.publishers.users());
    shutdown_thread = try std.Thread.spawn(.{}, Shutdown.run, .{&shutdown});
    const deadline = wizdns.platform.compat.time.monotonicNs() + std.time.ns_per_s;
    while (!box.publishers.isClosed()) {
        if (wizdns.platform.compat.time.monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(!shutdown.done.load(.acquire));
    // Deferred cleanup releases the pending wake before joining either thread.
}

test "owner mailbox: competing cancellation and completion publish one terminal" {
    const ConcurrentWaker = struct {
        calls: std.atomic.Value(usize) = .init(0),
        pub fn wake(self: *@This()) !void {
            _ = self.calls.fetchAdd(1, .monotonic);
        }
    };
    const Sender = struct {
        box: *Mailbox,
        ticket: Mailbox.Ticket,
        waker: *ConcurrentWaker,
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            self.send() catch |err| {
                self.failure = err;
            };
        }
        fn send(self: *@This()) !void {
            _ = try self.box.cancel(self.ticket, 2, self.waker);
            _ = try self.box.complete(self.ticket, 3, self.waker);
        }
    };
    var box = try Mailbox.init(std.testing.allocator, 1, 1);
    defer box.deinit();
    var waker: ConcurrentWaker = .{};
    const item = try box.submit(1, &waker);
    var senders: [8]Sender = undefined;
    var threads: [8]std.Thread = undefined;
    var started: usize = 0;
    {
        defer for (threads[0..started]) |thread| thread.join();
        for (&senders, &threads) |*sender, *thread| {
            sender.* = .{ .box = &box, .ticket = item.ticket, .waker = &waker };
            thread.* = try std.Thread.spawn(.{}, Sender.run, .{sender});
            started += 1;
        }
    }
    for (senders) |sender| if (sender.failure) |err| return err;
    try std.testing.expectEqual(@as(usize, 1), waker.calls.load(.acquire));
    var messages: [3]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 3), box.drainTo(&messages));
    try std.testing.expectEqual(@as(u32, 1), messages[0].payload.submit);
    try std.testing.expectEqual(@as(u32, 2), messages[1].payload.cancel);
    try std.testing.expectEqual(@as(u32, 3), messages[2].payload.terminal);
    try box.release(item.ticket);
    try box.requestStop(&waker);
}

test "owner mailbox: exhausted ticket generation retires admission without wrapping" {
    var box = try Mailbox.init(std.testing.allocator, 1, 1);
    defer box.deinit();
    box.slots[0].generation = std.math.maxInt(u32);
    var waker: Waker = .{};
    const published = try box.submit(1, &waker);
    try std.testing.expectEqual(std.math.maxInt(u32), published.ticket.generation);
    _ = try box.cancel(published.ticket, 2, &waker);
    _ = try box.complete(published.ticket, 3, &waker);
    var messages: [3]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 3), box.drainTo(&messages));
    try box.release(published.ticket);
    try std.testing.expectError(error.CapacityExceeded, box.submit(4, &waker));
    try std.testing.expect((try box.cancel(published.ticket, 5, &waker)) == .ignored);
    try std.testing.expect((try box.complete(.{ .incarnation = 1, .slot = 0, .generation = 0 }, 6, &waker)) == .ignored);
    try std.testing.expectError(error.StaleTicket, box.release(published.ticket));
    try std.testing.expectEqual(@as(usize, 0), box.state().pending);
    try std.testing.expectEqual(@as(usize, 0), box.state().live);
    try box.requestStop(&waker);
}

fn initMailbox(allocator: std.mem.Allocator) !void {
    var box = try Mailbox.init(allocator, 2, 1);
    defer box.deinit();
    var waker: Waker = .{};
    const published = try box.submit(1, &waker);
    _ = try box.complete(published.ticket, 2, &waker);
    try box.requestStop(&waker);
    var messages: [2]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 2), box.drainTo(&messages));
    try box.release(published.ticket);
}

test "owner mailbox: initialization allocation failures roll back slot and message storage" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initMailbox, .{});
}

test "owner mailbox: owned bodies survive wake failure and rejected publication retains ownership" {
    const Body = wizdns.runtime.response_body.ResponseBody;
    const BodyMailbox = wizdns.runtime.owner_mailbox.Mailbox(Body, u32, Body, void);
    var queue_allocator = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var payload_allocator = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = payload_allocator.allocator();
    var box = try BodyMailbox.init(queue_allocator.allocator(), 1, 1);
    defer box.deinit();
    var request = Body.allocatorOwned(allocator, try allocator.dupe(u8, "query"));
    defer request.deinit();
    var rejected = Body.allocatorOwned(allocator, try allocator.dupe(u8, "retry"));
    defer rejected.deinit();
    var response = Body.allocatorOwned(allocator, try allocator.dupe(u8, "reply"));
    defer response.deinit();
    var stale = Body.allocatorOwned(allocator, try allocator.dupe(u8, "stale"));
    defer stale.deinit();
    queue_allocator.fail_index = queue_allocator.alloc_index;
    queue_allocator.resize_fail_index = queue_allocator.resize_index;
    payload_allocator.fail_index = payload_allocator.alloc_index;
    payload_allocator.resize_fail_index = payload_allocator.resize_index;
    var waker: Waker = .{ .fail = true };
    const published = try box.submit(request, &waker);
    _ = Body.moveFrom(&request);
    try std.testing.expectEqual(error.InjectedWakeFailure, published.wake_error.?);
    try std.testing.expectError(error.CapacityExceeded, box.submit(rejected, &waker));
    try std.testing.expectEqualStrings("retry", rejected.slice());
    try std.testing.expectError(error.InjectedWakeFailure, box.requestStop(&waker));
    try std.testing.expectError(error.Stopping, box.submit(rejected, &waker));
    const canceled = try box.cancel(published.ticket, 7, &waker);
    try std.testing.expect(canceled.published == null);
    const completed = try box.complete(published.ticket, response, &waker);
    try std.testing.expect(completed == .published);
    _ = Body.moveFrom(&response);
    try std.testing.expect(completed.published == null);
    const wake_calls = waker.calls;
    try std.testing.expect((try box.complete(published.ticket, stale, &waker)) == .ignored);
    try std.testing.expectEqualStrings("stale", stale.slice());
    try std.testing.expectEqual(@as(usize, 0), payload_allocator.freed_bytes);

    var messages: [1]BodyMailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try std.testing.expectEqualStrings("query", messages[0].payload.submit.slice());
    messages[0].payload.submit.deinit();
    try std.testing.expectError(error.OperationPending, box.release(published.ticket));
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try std.testing.expectEqual(@as(u32, 7), messages[0].payload.cancel);
    try std.testing.expectError(error.OperationPending, box.release(published.ticket));
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try std.testing.expectEqualStrings("reply", messages[0].payload.terminal.slice());
    try std.testing.expectEqual(@as(usize, 1), box.state().live);
    messages[0].payload.terminal.deinit();
    try box.release(published.ticket);
    try std.testing.expect((try box.complete(published.ticket, stale, &waker)) == .ignored);
    try std.testing.expectEqual(wake_calls, waker.calls);
    try std.testing.expectEqual(@as(usize, 10), payload_allocator.freed_bytes);
    rejected.deinit();
    stale.deinit();
    try std.testing.expectEqual(@as(usize, 20), payload_allocator.freed_bytes);
    try std.testing.expectEqual(@as(usize, 0), box.state().pending);
    try std.testing.expectEqual(@as(usize, 0), box.state().live);
    try std.testing.expect(!queue_allocator.has_induced_failure);
    try std.testing.expect(!payload_allocator.has_induced_failure);
}

test "owner mailbox: partial drains retain notification and empty queues rearm" {
    var box = try Mailbox.init(std.testing.allocator, 1, 1);
    defer box.deinit();
    var waker: Waker = .{};
    const item = try box.submit(1, &waker);
    _ = try box.cancel(item.ticket, 2, &waker);
    try std.testing.expectEqual(@as(usize, 1), waker.calls);
    var messages: [1]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    _ = try box.complete(item.ticket, 3, &waker);
    try std.testing.expectEqual(@as(usize, 1), waker.calls);
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try std.testing.expectEqual(@as(usize, 1), box.drainTo(&messages));
    try box.release(item.ticket);
    const next = try box.submit(4, &waker);
    try std.testing.expectEqual(@as(usize, 2), waker.calls);
    _ = box.drainTo(&messages);
    _ = try box.complete(next.ticket, 5, &waker);
    try std.testing.expectEqual(@as(usize, 3), waker.calls);
    _ = box.drainTo(&messages);
    try box.release(next.ticket);
    try box.requestStop(&waker);
}

test "owner mailbox domain state shares the slot generation and publication mutex" {
    const State = struct { value: u64 };
    const Box = wizdns.runtime.owner_mailbox.Mailbox(u32, u32, noreturn, State);
    var box = try Box.init(std.testing.allocator, 1, 17);
    defer box.deinit();
    var waker: Waker = .{};
    defer box.requestStop(&waker) catch unreachable;
    var receiver = blk: {
        box.mutex.lockUncancelable(std.testing.io);
        defer box.mutex.unlock(std.testing.io);
        const published = try box.submitReceiverLocked(1);
        const state = box.stateAtLocked(published.ticket).?;
        state.* = .{ .value = 42 };
        try std.testing.expect(try box.cancelRetainedLocked(published.ticket, 1));
        try std.testing.expect(!try box.cancelRetainedLocked(published.ticket, 1));
        var messages: [2]Box.Message = undefined;
        try std.testing.expectEqual(@as(usize, 2), box.drainToLocked(&messages));
        try std.testing.expectEqual(@as(u64, 42), box.stateAtLocked(messages[0].ticket).?.value);
        try std.testing.expect(box.canceledLocked(messages[1].ticket));
        break :blk published;
    };
    const old_ticket = receiver.ticket;
    receiver.deinit();
    try box.release(old_ticket);
    var next = try box.submitReceiver(2, &waker);
    const next_ticket = next.receiver.ticket;
    next.receiver.deinit();
    try std.testing.expect(!std.meta.eql(old_ticket, next_ticket));
    box.mutex.lockUncancelable(std.testing.io);
    try std.testing.expect(box.stateAtLocked(old_ticket) == null);
    box.mutex.unlock(std.testing.io);
    var messages: [1]Box.Message = undefined;
    _ = box.drainTo(&messages);
    try box.release(next_ticket);
}
