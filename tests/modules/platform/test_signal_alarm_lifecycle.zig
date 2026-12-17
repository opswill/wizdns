// Verify POSIX shutdown alarm ownership, pipe flags, and callback errno preservation.
const std = @import("std");
const probe = @import("../../support/platform/signal_probe.zig");
const signal = @import("wizdns").platform.compat.signal;

test "POSIX signal teardown cancels its shutdown alarm" {
    try probe.requireCallbacks();
    try signal.init();
    defer signal.deinit();
    defer _ = probe.alarm(0);
    const callback = try probe.Callback.current();
    // Invoke the installed callback synchronously to inspect cleanup without timing waits.
    callback.invoke();
    try std.testing.expect(signal.shouldStop());
    signal.deinit();
    try std.testing.expectEqual(@as(c_uint, 0), probe.alarm(0));
}

test "POSIX signal teardown preserves an alarm it did not arm" {
    try probe.requireCallbacks();
    try signal.init();
    defer signal.deinit();
    defer _ = probe.alarm(0);
    _ = probe.alarm(60);
    signal.requestStop();
    signal.deinit();
    try std.testing.expect(probe.alarm(0) > 0);
}

test "POSIX stop pipe is nonblocking and closed on exec" {
    try probe.requireCallbacks();
    try signal.init();
    defer signal.deinit();
    const fd = signal.stopWakeupFd() orelse return error.MissingWakeup;
    const flags = try probe.pipeFlags(fd);
    try std.testing.expect(flags.nonblocking);
    try std.testing.expect(flags.close_on_exec);
}

test "POSIX signal callback preserves interrupted errno on failed diagnostic write" {
    try probe.requireCallbacks();
    try signal.init();
    defer signal.deinit();
    defer _ = probe.alarm(0);
    const callback = try probe.Callback.current();
    try std.testing.expect(try probe.invokeWithFailedDiagnostic(callback));
}

test "POSIX callback entering after teardown cannot rearm shutdown" {
    try probe.requireCallbacks();
    try signal.init();
    defer signal.deinit();
    defer _ = probe.alarm(0);
    const callback = try probe.Callback.current();
    signal.deinit();
    // Model a callback already selected by the OS but not yet executing at teardown.
    callback.invoke();
    const alarm_left = probe.alarm(0);
    try std.testing.expectEqual(@as(c_uint, 0), alarm_left);
    try std.testing.expect(!signal.shouldStop());
    try std.testing.expect(signal.stopWakeupFd() == null);
}

const ConcurrentSignal = struct {
    start: std.Io.Event = .unset,
    callback: probe.Callback,

    fn run(self: *ConcurrentSignal) void {
        self.start.waitUncancelable(std.testing.io);
        self.callback.invoke();
    }
};

test "POSIX teardown drains a concurrently admitted callback" {
    try probe.requireCallbacks();
    defer _ = probe.alarm(0);
    for (0..32) |_| {
        try signal.init();
        defer signal.deinit();
        var callback: ConcurrentSignal = .{ .callback = try probe.Callback.current() };
        const thread = try std.Thread.spawn(.{}, ConcurrentSignal.run, .{&callback});
        callback.start.set(std.testing.io);
        signal.deinit();
        thread.join();
        try std.testing.expectEqual(@as(c_uint, 0), probe.alarm(0));
        try std.testing.expect(!signal.shouldStop());
        try std.testing.expect(signal.stopWakeupFd() == null);
    }
}

test "POSIX full stop pipe preserves a readable stop notification" {
    try probe.requireCallbacks();
    try signal.init();
    defer signal.deinit();
    const capacity = try probe.stopPipeCapacity(signal.stopWakeupFd());
    const fd = signal.stopWakeupFd() orelse return error.MissingWakeup;
    for (0..capacity + 1) |_| signal.requestStop();
    try std.testing.expect(signal.shouldStop());
    try std.testing.expect(!signal.hasFailure());
    try std.testing.expectEqual(@as(isize, 1), try probe.readStopByte(fd));
    signal.drainStopWakeup();
}
