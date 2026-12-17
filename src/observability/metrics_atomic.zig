// Shared atomic counter and histogram helpers for metrics collection.

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const buckets = @import("metrics_buckets.zig");

pub fn initAtomicArray(comptime N: usize) [N]compat_atomic.Value(u64) {
    @setEvalBranchQuota(4096);
    var values: [N]compat_atomic.Value(u64) = undefined;
    inline for (0..N) |idx| {
        values[idx] = compat_atomic.Value(u64).init(0);
    }
    return values;
}

pub fn loadAtomicArray(comptime N: usize, values: *const [N]compat_atomic.Value(u64)) [N]u64 {
    var snapshot: [N]u64 = undefined;
    inline for (0..N) |idx| {
        snapshot[idx] = values[idx].load(.monotonic);
    }
    return snapshot;
}

pub fn observeHistogram(comptime N: usize, bounds: *const [N]u64, counts: *[N + 1]compat_atomic.Value(u64), sample: u64) void {
    inline for (0..N) |idx| {
        if (sample <= bounds[idx]) {
            _ = counts[idx].fetchAdd(1, .monotonic);
            return;
        }
    }
    _ = counts[N].fetchAdd(1, .monotonic);
}

pub fn observeDurationHistogram(counts: *[buckets.DURATION_BUCKET_COUNT]compat_atomic.Value(u64), duration_ns: u64) void {
    inline for (buckets.DURATION_BUCKETS_MS, 0..) |upper_ms, idx| {
        if (duration_ns <= upper_ms * std.time.ns_per_ms) {
            _ = counts[idx].fetchAdd(1, .monotonic);
            return;
        }
    }
    _ = counts[buckets.DURATION_BUCKETS_MS.len].fetchAdd(1, .monotonic);
}

pub fn saturatingDecrement(counter: *compat_atomic.Value(u64)) void {
    while (true) {
        const current = counter.load(.acquire);
        if (current == 0) return;
        if (counter.cmpxchgWeak(current, current - 1, .acq_rel, .acquire) == null) return;
    }
}
