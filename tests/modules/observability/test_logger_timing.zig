// Logger timing expiration and elapsed-format boundary regressions.
const std = @import("std");
const timing = @import("wizdns").internals.observability.logger_timing;

test "logger timing: expired request restarts without waiting for a sweep" {
    var tracker = timing.RequestTimingTracker{};
    defer tracker.deinit(std.testing.allocator);
    const second = std.time.ns_per_s;
    try std.testing.expectEqual(@as(?u64, 0), tracker.getOrInitElapsedNs(std.testing.allocator, "request1", second));
    try std.testing.expectEqual(@as(?u64, second), tracker.getOrInitElapsedNs(std.testing.allocator, "request1", 2 * second));
    try std.testing.expectEqual(@as(?u64, 0), tracker.getOrInitElapsedNs(std.testing.allocator, "request1", 63 * second));
    try std.testing.expectEqual(@as(?u64, second), tracker.getOrInitElapsedNs(std.testing.allocator, "request1", 64 * second));
    try std.testing.expectEqual(@as(usize, 1), tracker.entries.count());
}

test "logger timing: active request survives TTL and elapsed formatting rounds carry" {
    var tracker = timing.RequestTimingTracker{};
    defer tracker.deinit(std.testing.allocator);
    const second = std.time.ns_per_s;
    try std.testing.expectEqual(@as(?u64, 0), tracker.getOrInitElapsedNs(std.testing.allocator, "request2", second));
    try std.testing.expectEqual(@as(?u64, 60 * second), tracker.getOrInitElapsedNs(std.testing.allocator, "request2", 61 * second));
    try std.testing.expectEqual(@as(?u64, 120 * second), tracker.getOrInitElapsedNs(std.testing.allocator, "request2", 121 * second));
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("+2.000 ms", try timing.formatElapsedInto(&buf, 1_999_500));
    try std.testing.expectEqual(@as(u64, 0), timing.elapsedSinceNs(1, 2));
}
