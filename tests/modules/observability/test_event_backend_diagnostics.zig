// Event backend diagnostics report initial selection and capability transitions once.
const std = @import("std");
const wizdns = @import("wizdns");
const events = wizdns.platform.compat.events;
const Tracker = wizdns.observability.event_backend.Tracker;

test "event backend diagnostics suppress unchanged selection for every backend kind" {
    // Synthetic selections exercise diagnostics without claiming native platform coverage.
    var tracker: Tracker = .{};
    for ([_]events.Kind{ .epoll, .kqueue, .iocp, .poll, .wsapoll }) |kind| {
        const info: events.BackendInfo = .{ .kind = kind, .fallback_reason = null, .migrating = false };
        try std.testing.expect(tracker.report("test.event_backend", "listener", 1, info));
        try std.testing.expect(!tracker.report("test.event_backend", "listener", 1, info));
        try std.testing.expectEqual(kind, tracker.last.?.kind);
    }
}

test "event backend diagnostics retain fallback reason and migration changes with unchanged kind" {
    var tracker: Tracker = .{};
    const transitions = [_]events.BackendInfo{
        .{ .kind = .poll, .fallback_reason = null, .migrating = false },
        .{ .kind = .poll, .fallback_reason = error.UnsupportedOperation, .migrating = false },
        .{ .kind = .poll, .fallback_reason = error.PermissionDenied, .migrating = false },
        .{ .kind = .poll, .fallback_reason = error.PermissionDenied, .migrating = true },
        .{ .kind = .poll, .fallback_reason = error.PermissionDenied, .migrating = false },
        .{ .kind = .poll, .fallback_reason = null, .migrating = false },
    };
    for (transitions) |info| {
        try std.testing.expect(tracker.report("test.event_backend", "resolver", 2, info));
        try std.testing.expectEqual(info.fallback_reason, tracker.last.?.fallback_reason);
        try std.testing.expectEqual(info.migrating, tracker.last.?.migrating);
        try std.testing.expect(!tracker.report("test.event_backend", "resolver", 2, info));
    }
}

test "event backend diagnostic suppression is local to each owner" {
    const info: events.BackendInfo = .{ .kind = .epoll, .fallback_reason = null, .migrating = false };
    var first: Tracker = .{};
    var second: Tracker = .{};
    try std.testing.expect(first.report("test.event_backend", "resolver", 0, info));
    try std.testing.expect(!first.report("test.event_backend", "resolver", 0, info));
    try std.testing.expect(second.report("test.event_backend", "resolver", 1, info));
    try std.testing.expect(!second.report("test.event_backend", "resolver", 1, info));
}
