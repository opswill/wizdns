// Runtime startup latch tests.

const std = @import("std");
const wizdns = @import("wizdns");

const startup = wizdns.runtime.startup_latch;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const compat_poll = wizdns.platform.compat.poll;
const compat_socket = wizdns.platform.compat.socket;

test "runtime.startup_latch: notifyReady wakes waiter" {
    var latch = try startup.StartupLatch.init();
    defer latch.deinit();

    const worker = try std.Thread.spawn(.{}, struct {
        fn run(target: *startup.StartupLatch) void {
            const addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5353);
            startup.notifyReady("unit.startup", target, "UDP", addr, "u1");
        }
    }.run, .{&latch});
    defer worker.join();

    try latch.waitForCount(1, startup.DEFAULT_WAIT_TIMEOUT_MS);
    try std.testing.expectEqual(@as(usize, 1), latch.ready_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), latch.failed_count.load(.acquire));
}

test "runtime.startup_latch: markFailed aborts wait" {
    var latch = try startup.StartupLatch.init();
    defer latch.deinit();

    const worker = try std.Thread.spawn(.{}, struct {
        fn run(target: *startup.StartupLatch) void {
            target.markFailed();
        }
    }.run, .{&latch});
    defer worker.join();

    try std.testing.expectError(error.ListenerStartupFailed, latch.waitForCount(1, startup.DEFAULT_WAIT_TIMEOUT_MS));
    try std.testing.expectEqual(@as(usize, 0), latch.ready_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), latch.failed_count.load(.acquire));
}

test "runtime.startup_latch: waitForCount times out when no listener reports ready" {
    var latch = try startup.StartupLatch.init();
    defer latch.deinit();

    try std.testing.expectError(error.ListenerStartupTimeout, latch.waitForCount(1, 1));
}

test "runtime.startup_latch: broken wakeup fails without waiting for timeout" {
    var latch = try startup.StartupLatch.init();
    defer latch.deinit();

    compat_socket.close(latch.wakeup.recv_sock);
    const result = latch.waitForCount(1, 1000);
    latch.wakeup.recv_sock = compat_poll.INVALID_FD;

    try std.testing.expectError(error.ListenerStartupPollFailed, result);
}

test "runtime.startup_latch: an observed failure wins over a satisfied ready count" {
    var latch = try startup.StartupLatch.init();
    defer latch.deinit();
    latch.markReady();
    latch.markFailed();
    try std.testing.expectError(error.ListenerStartupFailed, latch.waitForCount(1, startup.DEFAULT_WAIT_TIMEOUT_MS));
}
