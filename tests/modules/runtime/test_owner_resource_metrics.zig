// Live owner resource gauges follow queued objects and consumed socket retirements.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const owner = wizdns.runtime.owner_loop;
const Loop = owner.OwnerLoop(compat.events.Backend, void);
const WaitMetrics = wizdns.runtime.wait_metrics.WaitMetrics;

fn expectResources(metrics: *const WaitMetrics, watches: u64, ready: u64, retiring: u64) !void {
    const snapshot = metrics.snapshot();
    try std.testing.expectEqual(watches, snapshot.watches);
    try std.testing.expectEqual(ready, snapshot.ready_objects);
    try std.testing.expectEqual(retiring, snapshot.retiring_watches);
}

fn newSocket() !compat.socket.socket_t {
    return compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
}

test "owner resource metrics seed attached owners and aggregate deduplicated work" {
    var metrics: WaitMetrics = .{};
    var first = try Loop.init(std.testing.allocator, 2, 1);
    defer first.deinit();
    var second = try Loop.init(std.testing.allocator, 1, 1);
    const a = try first.createObject();
    const b = try second.createObject();
    const watch = try first.adoptSocket(a, try newSocket());
    try first.closeSocket(watch);
    try first.schedule(a, .{ .work = true });
    first.attachWaitMetrics(&metrics);
    second.attachWaitMetrics(&metrics);
    try second.schedule(b, .{ .work = true });
    try second.schedule(b, .{ .io = true });
    try expectResources(&metrics, 1, 2, 1);
    try second.releaseObject(b);
    second.deinit();
    try expectResources(&metrics, 1, 1, 1);
    _ = try first.wait(0);
    try expectResources(&metrics, 1, 1, 1);
    _ = first.nextReady().?;
    try expectResources(&metrics, 1, 0, 1);
    try std.testing.expect((try first.nextWatchEvent(a)).?.result == .closed);
    try first.releaseObject(a);
    try expectResources(&metrics, 0, 0, 0);
}

test "owner resource metrics retain detached watches until consumed and count canceled handoff once" {
    var metrics: WaitMetrics = .{};
    var loop = try Loop.init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    loop.attachWaitMetrics(&metrics);
    const object = try loop.createObject();
    for ([_]bool{ false, true }) |cancel| {
        const watch = try loop.adoptSocket(object, try newSocket());
        try expectResources(&metrics, 1, 0, 0);
        try loop.detachSocket(watch);
        try loop.detachSocket(watch);
        try expectResources(&metrics, 1, 0, 1);
        _ = try loop.wait(0);
        try expectResources(&metrics, 1, 1, 1);
        if (cancel) {
            try loop.closeSocket(watch);
            try loop.closeSocket(watch);
        }
        try expectResources(&metrics, 1, 1, 1);
        const event = (try loop.nextWatchEvent(object)).?;
        if (cancel) {
            try std.testing.expect(event.result == .closed);
        } else {
            try std.testing.expect(event.result == .detached);
            compat.socket.close(event.result.detached);
        }
        try expectResources(&metrics, 0, 1, 0);
        try std.testing.expectError(error.StaleWatch, loop.closeSocket(watch));
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        _ = loop.nextReady().?;
        try expectResources(&metrics, 0, 0, 0);
    }
    try loop.releaseObject(object);
}

test "owner resource metrics timer cancellation preserves merged work and release removes queued objects" {
    var metrics: WaitMetrics = .{};
    var loop = try Loop.init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    loop.attachWaitMetrics(&metrics);
    const object = try loop.createObject();
    try loop.setDeadline(object, 0);
    _ = try loop.wait(0);
    try expectResources(&metrics, 0, 1, 0);
    try loop.setDeadline(object, null);
    try expectResources(&metrics, 0, 0, 0);
    try loop.setDeadline(object, 0);
    _ = try loop.wait(0);
    try loop.schedule(object, .{ .work = true });
    try loop.setDeadline(object, null);
    try expectResources(&metrics, 0, 1, 0);
    const ready = loop.nextReady().?;
    try std.testing.expect(ready.reasons.work and !ready.reasons.timer);
    try loop.schedule(object, .{ .work = true });
    try loop.releaseObject(object);
    try expectResources(&metrics, 0, 0, 0);
    const replacement = try loop.createObject();
    try std.testing.expectError(error.StaleObject, loop.schedule(object, .{ .work = true }));
    try expectResources(&metrics, 0, 0, 0);
    try loop.releaseObject(replacement);
}
