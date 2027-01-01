// Runtime limits tests.

const std = @import("std");
const wizdns = @import("wizdns");

const runtime_limits = wizdns.runtime.limits;

test "runtime.limits: default core values are fixed config-domain defaults" {
    try std.testing.expectEqual(@as(usize, 2), runtime_limits.DEFAULT_LISTENER_WORKER_COUNT);
    try std.testing.expectEqual(@as(usize, 4), runtime_limits.DEFAULT_DOH_STREAM_WORKER_COUNT);
    try std.testing.expectEqual(@as(usize, 512), runtime_limits.DEFAULT_LISTENER_QUERY_CONCURRENCY);
    try std.testing.expectEqual(@as(usize, 64), runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY);
    try std.testing.expectEqual(@as(usize, 2), runtime_limits.DEFAULT_REFRESH_CONCURRENCY);
    try std.testing.expectEqual(@as(usize, 256), runtime_limits.MAX_LISTENER_WORKER_COUNT);
    try std.testing.expectEqual(@as(usize, 262_144), runtime_limits.MAX_LISTENER_QUERY_CONCURRENCY);
    try std.testing.expectEqual(@as(usize, 4096), runtime_limits.MAX_UPSTREAM_QUERY_CONCURRENCY);
    try std.testing.expectEqual(@as(usize, 256), runtime_limits.MAX_REFRESH_CONCURRENCY);
}

test "runtime.limits: refresh queue holds 1024 entries per active operation" {
    try std.testing.expectEqual(1024, runtime_limits.refreshBudget(1).waiting);
    try std.testing.expectEqual(3072, runtime_limits.refreshBudget(3).waiting);
    try std.testing.expectEqual(64 * 1024 * 1024, runtime_limits.refreshBudget(runtime_limits.MAX_REFRESH_CONCURRENCY).payload_bytes);
    try std.testing.expectEqual(262144, runtime_limits.refreshBudget(runtime_limits.MAX_REFRESH_CONCURRENCY).waiting);
}

test "runtime.limits: disabled cache keeps refresh queue minimal" {
    try std.testing.expectEqual(0, runtime_limits.refreshBudget(0).waiting);
}
