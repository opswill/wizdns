// Platform compat primitives tests.

const std = @import("std");
const wizdns = @import("wizdns");

const compat_poll = wizdns.platform.compat.poll;
const compat_net = wizdns.platform.compat.net;
const compat_random = wizdns.platform.compat.random;
const compat_signal = wizdns.platform.compat.signal;
const compat_wakeup = wizdns.platform.compat.wakeup;

test "platform.poll: error events share one classification" {
    try std.testing.expect(compat_poll.hasError(@intCast(compat_poll.POLL.ERR)));
    try std.testing.expect(compat_poll.hasError(@intCast(compat_poll.POLL.HUP)));
    try std.testing.expect(compat_poll.hasError(@intCast(compat_poll.POLL.NVAL)));
    try std.testing.expect(!compat_poll.hasError(@intCast(compat_poll.POLL.IN | compat_poll.POLL.OUT)));
}

test "platform.poll: error set stays uniform across platforms" {
    const ReturnType = @typeInfo(@TypeOf(compat_poll.poll)).@"fn".return_type.?;
    try std.testing.expectEqual(compat_poll.PollError!usize, ReturnType);
    const err: compat_poll.PollError = error.Interrupted;
    switch (err) {
        error.Interrupted => {},
        else => return error.TestUnexpectedResult,
    }
}

test "platform.compat.wakeup: trigger makes recv socket readable and drain clears it" {
    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();

    var fds = [_]compat_poll.pollfd{.{
        .fd = wakeup.recv_sock,
        .events = @intCast(compat_poll.POLL.IN),
        .revents = 0,
    }};

    try std.testing.expectEqual(@as(usize, 0), try compat_poll.poll(&fds, 0));

    wakeup.trigger();
    try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 100));
    try std.testing.expect((fds[0].revents & @as(i16, @intCast(compat_poll.POLL.IN))) != 0);

    try wakeup.drain();
    fds[0].revents = 0;
    try std.testing.expectEqual(@as(usize, 0), try compat_poll.poll(&fds, 0));
}

test "platform.compat.wakeup: repeated triggers rearm once after drain" {
    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();

    for (0..64) |_| wakeup.trigger();

    var fds = [_]compat_poll.pollfd{.{
        .fd = wakeup.recv_sock,
        .events = @intCast(compat_poll.POLL.IN),
        .revents = 0,
    }};
    try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 100));

    try wakeup.drain();
    fds[0].revents = 0;
    try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 100));

    try wakeup.drain();
    fds[0].revents = 0;
    try std.testing.expectEqual(@as(usize, 0), try compat_poll.poll(&fds, 0));
}

test "platform.compat.signal: requestStop notifies wakeup fd and deinit resets flag" {
    try compat_signal.init();
    defer compat_signal.deinit();

    const stop_fd = compat_signal.stopWakeupFd() orelse return error.TestExpectedStopWakeup;
    try std.testing.expect(!compat_signal.shouldStop());

    compat_signal.requestStop();
    try std.testing.expect(compat_signal.shouldStop());

    var fds = [_]compat_poll.pollfd{.{
        .fd = stop_fd,
        .events = @intCast(compat_poll.POLL.IN),
        .revents = 0,
    }};
    try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 100));
    compat_signal.drainStopWakeup();

    compat_signal.deinit();
    try std.testing.expect(!compat_signal.shouldStop());
}

test "platform.compat.signal: repeated init preserves a pending stop" {
    try compat_signal.init();
    defer compat_signal.deinit();
    try compat_signal.init();
    defer compat_signal.deinit();

    compat_signal.requestStop();
    compat_signal.deinit();
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(compat_signal.stopWakeupFd() != null);

    compat_signal.deinit();
    try std.testing.expect(!compat_signal.shouldStop());
    try std.testing.expect(compat_signal.stopWakeupFd() == null);
}

test "platform.compat.signal: failure survives stop and nested lifecycle until final teardown" {
    try compat_signal.init();
    defer compat_signal.deinit();
    try std.testing.expect(!compat_signal.hasFailure());
    compat_signal.requestStop();
    try std.testing.expect(!compat_signal.hasFailure());
    compat_signal.drainStopWakeup();

    compat_signal.requestFailure();
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(compat_signal.hasFailure());
    var fds = [_]compat_poll.pollfd{.{
        .fd = compat_signal.stopWakeupFd() orelse return error.TestExpectedStopWakeup,
        .events = @intCast(compat_poll.POLL.IN),
        .revents = 0,
    }};
    try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 100));
    try compat_signal.init();
    defer compat_signal.deinit();
    compat_signal.requestStop();
    compat_signal.deinit();
    try std.testing.expect(compat_signal.hasFailure());
    compat_signal.deinit();
    try std.testing.expect(!compat_signal.hasFailure());
    try compat_signal.init();
    defer compat_signal.deinit();
    try std.testing.expect(!compat_signal.hasFailure());
    try std.testing.expect(!compat_signal.shouldStop());
}

test "platform.compat.net: wait helpers stop immediately after requestStop" {
    try compat_signal.init();
    defer compat_signal.deinit();

    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();

    compat_signal.requestStop();
    try std.testing.expectError(error.Interrupted, compat_net.waitReadable(wakeup.recv_sock, 1000));
}

test "platform.compat.net: deadline conversion preserves infinite expired and saturated bounds" {
    try std.testing.expectEqual(@as(i32, -1), try compat_net.remainingMs(null));
    try std.testing.expectError(error.Timeout, compat_net.remainingMs(wizdns.platform.compat.time.monotonicNs() - 1));

    try std.testing.expectEqual(std.math.maxInt(i32), try compat_net.remainingMs(std.math.maxInt(u64)));
    try std.testing.expectEqual(std.math.maxInt(u64), compat_net.makeDeadlineNs(std.math.maxInt(u64)).?);
}

test "platform.compat.random: uintLessThan always stays within upper bound" {
    compat_random.bytes(&[_]u8{});

    try std.testing.expectEqual(@as(u32, 0), compat_random.uintLessThan(u32, 0));
    try std.testing.expectEqual(@as(u32, 0), compat_random.uintLessThan(u32, 1));

    var i: usize = 0;
    while (i < 256) : (i += 1) {
        const value = compat_random.uintLessThan(u32, 7);
        try std.testing.expect(value < 7);
    }
}

test "platform.wakeup: failed drain retains notification state and stream EOF fails drain" {
    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();
    wakeup.trigger();
    wakeup.trigger();
    // Wait for the coalesced notification before draining; loopback delivery is
    // asynchronous on some hosts and drain() must observe the queued byte.
    try compat_net.waitReadable(wakeup.recv_sock, 1000);
    const pending = wakeup.pending_state.load(.acquire);
    const recv_fd = wakeup.recv_sock;
    wakeup.recv_sock = compat_poll.INVALID_FD;
    const outcome = wakeup.drain();
    wakeup.recv_sock = recv_fd;
    if (outcome) |_| return error.ExpectedDrainFailure else |_| {}
    try std.testing.expectEqual(pending, wakeup.pending_state.load(.acquire));
    try wakeup.drain();
    // Draining a dirty notification rearms one byte; consume it before polling.
    try compat_net.waitReadable(recv_fd, 1000);
    try wakeup.drain();
    var fds = [_]compat_poll.pollfd{.{ .fd = recv_fd, .events = @intCast(compat_poll.POLL.IN), .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 0), try compat_poll.poll(&fds, 0));
    wakeup.trigger();
    try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 100));
    try wakeup.drain();
    // Closing the write end turns the stream wakeup into a broken control channel.
    wizdns.platform.compat.socket.close(wakeup.send_sock);
    wakeup.send_sock = compat_poll.INVALID_FD;
    try compat_net.waitReadable(recv_fd, 1000);
    try std.testing.expectError(error.ConnectionClosed, wakeup.drain());
}
