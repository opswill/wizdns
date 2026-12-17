// Stop subscriptions preserve wake lifetime, late registration and process stop broadcast.
const std = @import("std");
const wizdns = @import("wizdns");
const stop = wizdns.internals.runtime.stop_source;
const compat = wizdns.platform.compat;
const Counter = struct {
    calls: usize = 0,
    fn notify(context: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(context));
        self.calls += 1;
    }
};

test "stop source: retained subscribers wake once and late subscriptions wake immediately" {
    var source: stop.Source = .{};
    defer source.deinit();
    var first: stop.Subscription = .{};
    var removed: stop.Subscription = .{};
    var late: stop.Subscription = .{};
    var a: Counter = .{};
    var b: Counter = .{};
    var c: Counter = .{};
    source.subscribe(&first, &a, Counter.notify);
    source.subscribe(&removed, &b, Counter.notify);
    source.unsubscribe(&removed);
    try std.testing.expect(!source.isStopped());
    source.stop();
    try std.testing.expect(source.isStopped());
    source.stop();
    source.subscribe(&late, &c, Counter.notify);
    source.stop();
    try std.testing.expectEqual(@as(usize, 1), a.calls);
    try std.testing.expectEqual(@as(usize, 0), b.calls);
    try std.testing.expectEqual(@as(usize, 1), c.calls);
    source.unsubscribe(&first);
    source.unsubscribe(&late);
}

test "stop source: unsubscribe waits for the final wake before context retirement" {
    const Blocking = struct {
        entered: std.atomic.Value(bool) = .init(false),
        leave: std.atomic.Value(bool) = .init(false),
        fn notify(context: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.entered.store(true, .release);
            while (!self.leave.load(.acquire)) std.atomic.spinLoopHint();
        }
    };
    const Retire = struct {
        source: *stop.Source,
        subscription: *stop.Subscription,
        entered: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.entered.store(true, .release);
            self.source.unsubscribe(self.subscription);
            self.done.store(true, .release);
        }
    };
    var source: stop.Source = .{};
    defer source.deinit();
    var subscription: stop.Subscription = .{};
    var context: Blocking = .{};
    source.subscribe(&subscription, &context, Blocking.notify);
    const sender = try std.Thread.spawn(.{}, stop.Source.stop, .{&source});
    defer sender.join();
    defer context.leave.store(true, .release);
    while (!context.entered.load(.acquire)) std.Thread.yield() catch {};
    var retire = Retire{ .source = &source, .subscription = &subscription };
    const receiver = try std.Thread.spawn(.{}, Retire.run, .{&retire});
    defer receiver.join();
    defer context.leave.store(true, .release);
    while (!retire.entered.load(.acquire)) std.Thread.yield() catch {};
    try std.testing.expect(!retire.done.load(.acquire));
    context.leave.store(true, .release);
}

test "stop source: relay borrows process stop descriptor without consuming its notification" {
    try compat.signal.init();
    defer compat.signal.deinit();
    var source: stop.Source = .{};
    defer source.deinit();
    var subscription: stop.Subscription = .{};
    var counter: Counter = .{};
    source.subscribe(&subscription, &counter, Counter.notify);
    defer source.unsubscribe(&subscription);
    const fd = compat.signal.stopWakeupFd().?;
    const Relay = struct {
        fn run(input: *stop.Source, descriptor: compat.socket.socket_t) void {
            stop.runSignalRelay(input, descriptor) catch unreachable;
        }
    };
    const thread = try std.Thread.spawn(.{}, Relay.run, .{ &source, fd });
    compat.signal.requestStop();
    thread.join();
    try std.testing.expectEqual(@as(usize, 1), counter.calls);
    var fds = [_]compat.poll.pollfd{.{ .fd = fd, .events = @intCast(compat.poll.POLL.IN), .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), try compat.poll.poll(&fds, 0));
    try std.testing.expect(fds[0].revents & compat.poll.POLL.IN != 0);
}
