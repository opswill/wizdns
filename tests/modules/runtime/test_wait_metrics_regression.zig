// Concurrent owner wait observations preserve aggregate counts and maximum set size.
const std = @import("std");
const WaitMetrics = @import("wizdns").runtime.wait_metrics.WaitMetrics;

test "wait metrics: eight concurrent owners aggregate success empty and error returns" {
    const Worker = struct {
        fn run(metrics: *WaitMetrics, fd_count: usize, ready: ?usize) void {
            var instance = @import("wizdns").runtime.wait_metrics.Instance.init(metrics, .{ .backend = .poll, .fallback = .unsupported_provider });
            defer instance.deinit();
            for (0..64) |_| {
                instance.update(.{ .backend = if (fd_count % 2 == 0) .poll else .epoll, .fallback = if (fd_count % 2 == 0) .unsupported_provider else null });
                metrics.begin(fd_count, if (fd_count % 2 == 0) .poll else .epoll);
                metrics.end(ready);
            }
        }
    };
    var metrics: WaitMetrics = .{};
    var threads: [8]std.Thread = undefined;
    var started: usize = 0;
    errdefer for (threads[0..started]) |thread| thread.join();
    for (&threads, 0..) |*thread, i| {
        const ready: ?usize = switch (i % 4) {
            0, 1 => 1,
            2 => 0,
            else => null,
        };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{ &metrics, i + 1, ready });
        started += 1;
    }
    for (threads) |thread| thread.join();
    started = 0;
    const snapshot = metrics.snapshot();
    try std.testing.expectEqualSlices(u64, &@as([6]u64, @splat(0)), &snapshot.backend_instances);
    try std.testing.expectEqualSlices(u64, &@as([6]u64, @splat(0)), &snapshot.fallback_instances);
    try std.testing.expectEqual(@as(u64, 512), snapshot.calls);
    try std.testing.expectEqual(@as(u64, 256), snapshot.backend_calls[@backingInt(@import("wizdns").runtime.wait_metrics.Backend.epoll)]);
    try std.testing.expectEqual(@as(u64, 256), snapshot.backend_calls[@backingInt(@import("wizdns").runtime.wait_metrics.Backend.poll)]);
    try std.testing.expectEqual(@as(u64, 256), snapshot.ready_entries);
    try std.testing.expectEqual(@as(u64, 128), snapshot.empty_returns);
    try std.testing.expectEqual(@as(u64, 128), snapshot.errors);
    try std.testing.expectEqual(@as(u64, 2304), snapshot.fd_samples);
    try std.testing.expectEqual(@as(u64, 8), snapshot.fd_peak);
}

test "event instances track lifetime fallback transitions and idempotent cleanup independently of waits" {
    const wm = @import("wizdns").runtime.wait_metrics;
    var metrics: WaitMetrics = .{};
    var first = wm.Instance.init(&metrics, .{ .backend = .epoll });
    defer first.deinit();
    var second = wm.Instance.init(&metrics, .{ .backend = .poll });
    defer second.deinit();
    try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().calls);
    first.update(.{ .backend = .poll, .fallback = .unsupported_provider });
    first.update(.{ .backend = .poll, .fallback = .unsupported_provider });
    try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().backend_instances[@backingInt(wm.Backend.epoll)]);
    try std.testing.expectEqual(@as(u64, 2), metrics.snapshot().backend_instances[@backingInt(wm.Backend.poll)]);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().fallback_instances[@backingInt(wm.Backend.poll)]);
    first.deinit();
    first.deinit();
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().backend_instances[@backingInt(wm.Backend.poll)]);
    try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().fallback_instances[@backingInt(wm.Backend.poll)]);
}

test "event metrics track backend and provider fallback reasons across migration" {
    const wm = @import("wizdns").runtime.wait_metrics;
    try std.testing.expectEqual(@as(?wm.Fallback, null), wm.fallbackReason(null));
    try std.testing.expectEqual(wm.Fallback.unsupported_backend, wm.fallbackReason(error.UnsupportedEventBackend).?);
    try std.testing.expectEqual(wm.Fallback.unsupported_provider, wm.fallbackReason(error.UnsupportedSocketProvider).?);
    try std.testing.expectEqual(wm.Fallback.other, wm.fallbackReason(error.UnknownFailure).?);
    var metrics: WaitMetrics = .{};
    var instance = wm.Instance.init(&metrics, .{ .backend = .iocp, .fallback = .unsupported_provider, .migrating = true });
    instance.update(.{ .backend = .wsapoll, .fallback = .unsupported_provider });
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().fallback_reasons[@backingInt(wm.Fallback.unsupported_provider)]);
    for (metrics.snapshot().migrating_instances) |count| try std.testing.expectEqual(@as(u64, 0), count);
    instance.update(.{ .backend = .wsapoll, .fallback = .unsupported_backend });
    try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().fallback_reasons[@backingInt(wm.Fallback.unsupported_provider)]);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().fallback_reasons[@backingInt(wm.Fallback.unsupported_backend)]);
    instance.deinit();
    for (metrics.snapshot().fallback_reasons) |count| try std.testing.expectEqual(@as(u64, 0), count);
}

test "wait metrics: total calls derive from backend samples including unfinished waits" {
    const wm = @import("wizdns").runtime.wait_metrics;
    var metrics: WaitMetrics = .{};
    for (std.meta.tags(wm.Backend), 0..) |backend, index| {
        metrics.begin(index + 1, backend);
        const during = metrics.snapshot();
        try std.testing.expectEqual(@as(u64, @intCast(index + 1)), during.calls);
        try std.testing.expectEqual(@as(u64, 1), during.backend_calls[@backingInt(backend)]);
        metrics.end(if (index % 2 == 0) 0 else null);
    }
    const result = metrics.snapshot();
    try std.testing.expectEqual(@as(u64, wm.backend_count), result.calls);
    try std.testing.expectEqual(@as(u64, 0), result.ready_entries);
    try std.testing.expectEqual(@as(u64, (wm.backend_count + 1) / 2), result.empty_returns);
    try std.testing.expectEqual(@as(u64, wm.backend_count / 2), result.errors);
}
