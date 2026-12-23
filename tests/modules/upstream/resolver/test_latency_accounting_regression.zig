// Resolver and adaptive scoring retain submillisecond samples and recover penalties.
const std = @import("std");
const compat_atomic = @import("wizdns").platform.compat.atomic;
const wizdns = @import("wizdns");
const metrics = wizdns.internals.upstream.resolver.metrics;
const Stats = wizdns.internals.upstream.strategy.UpstreamStats;

test "resolver latency preserves submillisecond and zero samples without overflow" {
    for ([_]struct { ns: u64, encoded: u64 }{
        .{ .ns = 0, .encoded = 1 },
        .{ .ns = 100_000, .encoded = 103 },
        .{ .ns = 900_000, .encoded = 922 },
        .{ .ns = 1_100_000, .encoded = 1127 },
    }) |case| {
        var value: compat_atomic.Value(u64) = .init(0);
        metrics.updateEwmaLatency(&value, case.ns);
        try std.testing.expectEqual(case.encoded, value.load(.acquire));
    }
    var zero: compat_atomic.Value(u64) = .init(0);
    metrics.updateEwmaLatency(&zero, 0);
    metrics.updateEwmaLatency(&zero, 8 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u64, 1025), zero.load(.acquire));
    metrics.updateEwmaLatency(&zero, std.math.maxInt(u64));
    try std.testing.expect(zero.load(.acquire) > 1025);
}

test "resolver and group penalty decay reaches zero monotonically" {
    for ([_]u64{ 0, 1, 7, 8, std.math.maxInt(u64) }) |initial| {
        var penalty: compat_atomic.Value(u64) = .init(initial);
        var stats = Stats.init();
        stats.total_penalty_ms.store(initial, .release);
        for (0..1024) |_| {
            const before = penalty.load(.acquire);
            metrics.decayPenalty(&penalty);
            stats.record(0, true);
            try std.testing.expect(penalty.load(.acquire) <= before);
            try std.testing.expectEqual(penalty.load(.acquire), stats.total_penalty_ms.load(.acquire));
        }
        try std.testing.expectEqual(@as(u64, 0), penalty.load(.acquire));
    }
}

test "adaptive score distinguishes submillisecond latencies" {
    var fast = Stats.init();
    var slow = Stats.init();
    fast.ewma_latency_x1024.store(0, .release);
    slow.ewma_latency_x1024.store(0, .release);
    fast.record(100_000, true);
    slow.record(900_000, true);
    try std.testing.expectEqual(@as(u64, 102), fast.getScore());
    try std.testing.expectEqual(@as(u64, 921), slow.getScore());
}

test "owner histogram batches publish complete counters including the final partial batch" {
    var local: metrics.DurationBatch = .{};
    var counts: [metrics.DURATION_BUCKET_COUNT]compat_atomic.Value(u64) = @splat(.init(0));
    var sum: compat_atomic.Value(u64) = .init(0);
    var count: compat_atomic.Value(u64) = .init(0);
    local.observe(100_000);
    local.observe(900_000);
    local.observe(1_100_000);
    try std.testing.expectEqual(@as(u64, 0), count.load(.monotonic));
    local.publish(&counts, &sum, &count);
    try std.testing.expectEqual(@as(u64, 3), count.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2_100_000), sum.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2), counts[0].load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), counts[1].load(.monotonic));
    local.observe(100);
    local.publish(&counts, &sum, &count);
    local.publish(&counts, &sum, &count);
    try std.testing.expectEqual(@as(u64, 4), count.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2_100_100), sum.load(.monotonic));
}
