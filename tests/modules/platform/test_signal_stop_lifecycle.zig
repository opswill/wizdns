// Verify concurrent stop notifications remain safe while their owner shuts down.
const std = @import("std");
const signal = @import("wizdns").platform.compat.signal;

fn requestStops() void {
    for (0..128) |_| signal.requestStop();
}

test "signal teardown serializes concurrent stop requests" {
    for (0..16) |_| {
        try signal.init();
        defer signal.deinit();
        const thread = try std.Thread.spawn(.{}, requestStops, .{});
        signal.deinit();
        thread.join();
        try std.testing.expect(signal.stopWakeupFd() == null);
    }
    try signal.init();
    defer signal.deinit();
    try std.testing.expect(!signal.shouldStop());
    signal.requestStop();
    try std.testing.expect(signal.shouldStop());
    try std.testing.expect(signal.stopWakeupFd() != null);
}

test "Windows signal teardown restores the previous abort handler" {
    const Abort = @import("../../support/platform/signal_probe.zig").WindowsAbort;
    const original = try Abort.replace(Abort.marker);
    defer _ = Abort.replace(original) catch unreachable;
    {
        try signal.init();
        defer signal.deinit();
        try signal.init();
        signal.deinit();
    }
    try std.testing.expect(try Abort.replace(Abort.marker) == Abort.marker);
}
