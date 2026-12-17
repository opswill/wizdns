// src/upstream/resolver/metrics.zig - 上游解析指标记录与快照

const std = @import("std");
const compat_atomic = @import("../../platform/mod.zig").compat.atomic;
const metrics_buckets = @import("../../observability/metrics_buckets.zig");

pub const DURATION_BUCKET_COUNT = metrics_buckets.DURATION_BUCKET_COUNT;
pub const RCODE_BUCKET_COUNT: usize = metrics_buckets.RCODE_BUCKET_COUNT;

pub const CircuitState = enum(u8) {
    closed,
    half_open,
    open,
};

pub const RuntimeState = enum(u8) {
    cold,
    warm,
    hot,
    draining,

    pub fn asString(self: RuntimeState) []const u8 {
        return switch (self) {
            .cold => "cold",
            .warm => "warm",
            .hot => "hot",
            .draining => "draining",
        };
    }

    pub fn asGauge(self: RuntimeState) u8 {
        return @backingInt(self);
    }
};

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

pub fn rcodeBucketIndex(rcode: u16) usize {
    return @backingInt(metrics_buckets.RcodeBucket.fromRcode(rcode));
}

pub fn latencyX1024(duration_ns: u64) u64 {
    return @intCast(@as(u128, duration_ns) * 1024 / std.time.ns_per_ms);
}

pub fn updateEwmaLatency(target: *compat_atomic.Value(u64), duration_ns: u64) void {
    const sample = latencyX1024(duration_ns);
    var cur = target.load(.acquire);
    while (true) {
        const updated: u64 = if (cur == 0) sample + 1 else @intCast((@as(u128, cur - 1) * 7 + sample) / 8 + 1);
        if (target.cmpxchgWeak(cur, updated, .acq_rel, .acquire)) |actual| {
            cur = actual;
        } else return;
    }
}

pub fn decayPenalty(target: *compat_atomic.Value(u64)) void {
    var pen = target.load(.acquire);
    while (pen > 0) {
        const new_pen = pen - (pen / 8 + @intFromBool(pen % 8 != 0));
        if (target.cmpxchgWeak(pen, new_pen, .acq_rel, .acquire)) |actual| {
            pen = actual;
        } else return;
    }
}

pub const MetricsSnapshot = struct {
    protocol: []const u8,
    requests_total: u64,
    responses_by_rcode: [RCODE_BUCKET_COUNT]u64,
    request_duration_counts: [DURATION_BUCKET_COUNT]u64,
    request_duration_sum_ns: u64,
    request_duration_count: u64,
    lane_queue_wait_counts: [DURATION_BUCKET_COUNT]u64,
    lane_queue_wait_sum_ns: u64,
    lane_queue_wait_count: u64,
    lane_completion_latency_counts: [DURATION_BUCKET_COUNT]u64,
    lane_completion_latency_sum_ns: u64,
    lane_completion_latency_count: u64,
    success_total: u64,
    failures_total: u64,
    timeout_total: u64,
    canceled_total: u64,
    timeout_ratio_x10000: u32 = 0,
    error_ratio_x10000: u32 = 0,
    fd_quota_exceeded_total: u64 = 0,
    system_fd_quota_exceeded_total: u64 = 0,
    socket_buffer_exhausted_total: u64 = 0,
    allocator_out_of_memory_total: u64 = 0,
    upstream_overload_total: u64 = 0,
    other_error_total: u64 = 0,
    latency_ewma_ms: f64,
    penalty_ms: u64,
    inflight: usize,
    quic_native_capacity_bytes: usize = 0,
    quic_native_used_bytes: usize = 0,
    quic_native_rejected: u64 = 0,
    target_concurrency: usize,
    budget_rejected_total: u64,
    circuit_state: CircuitState,
    circuit_open_total: u64,
    connection_reuse_total: u64,
    runtime_state: RuntimeState = .cold,
    runtime_generation: u64 = 0,
    runtime_driver_count: usize = 0,
    runtime_lane_count: usize = 0,
    runtime_last_used_ns: u64 = 0,
    runtime_wait: @import("../../runtime/wait_metrics.zig").Snapshot = .{},
    runtime_warm_total: u64 = 0,
    runtime_create_fail_total: u64 = 0,
    runtime_pressure_count: u64 = 0,
    transport_connection_budget_target: usize = 0,
    transport_peer_capacity_known_lanes: usize = 0,
    transport_peer_capacity_ready_lanes: usize = 0,
    transport_peer_stream_capacity_total: usize = 0,
};

pub const TransportFailureClass = enum {
    timeout,
    fd_quota_exceeded,
    system_fd_quota_exceeded,
    socket_buffer_exhausted,
    allocator_out_of_memory,
    upstream_overload,
    other_error,

    pub fn asReason(self: TransportFailureClass) []const u8 {
        return switch (self) {
            .timeout => "timeout",
            .fd_quota_exceeded => "fd_quota_exceeded",
            .system_fd_quota_exceeded => "system_fd_quota_exceeded",
            .socket_buffer_exhausted => "socket_buffer_exhausted",
            .allocator_out_of_memory => "allocator_out_of_memory",
            .upstream_overload => "upstream_overload",
            .other_error => "other_error",
        };
    }
};

pub fn classifyTransportFailure(err: anyerror) TransportFailureClass {
    return switch (err) {
        error.Timeout, error.HandshakeTimeout => .timeout,
        error.ProcessFdQuotaExceeded => .fd_quota_exceeded,
        error.SystemFdQuotaExceeded => .system_fd_quota_exceeded,
        error.SystemResources => .socket_buffer_exhausted,
        error.OutOfMemory => .allocator_out_of_memory,
        error.HttpError,
        error.ConnectionReset,
        error.StreamReset,
        error.UnsupportedProtocol,
        error.UpstreamBusy,
        error.UpstreamBudgetExceeded,
        => .upstream_overload,
        else => .other_error,
    };
}

pub const DurationBatch = struct {
    counts: [DURATION_BUCKET_COUNT]u64 = @splat(0),
    sum_ns: u64 = 0,
    count: u64 = 0,

    pub fn observe(self: *DurationBatch, duration_ns: u64) void {
        var bucket: usize = 0;
        while (bucket < metrics_buckets.DURATION_BUCKETS_MS.len and duration_ns > metrics_buckets.DURATION_BUCKETS_MS[bucket] * std.time.ns_per_ms) : (bucket += 1) {}
        self.counts[bucket] += 1;
        self.sum_ns +%= duration_ns;
        self.count += 1;
    }

    pub fn publish(self: *DurationBatch, counts: *[DURATION_BUCKET_COUNT]compat_atomic.Value(u64), sum: *compat_atomic.Value(u64), count: *compat_atomic.Value(u64)) void {
        if (self.count == 0) return;
        for (&self.counts, counts) |*local, *shared| {
            if (local.* != 0) _ = shared.fetchAdd(local.*, .monotonic);
        }
        _ = sum.fetchAdd(self.sum_ns, .monotonic);
        _ = count.fetchAdd(self.count, .monotonic);
        self.* = .{};
    }
};

pub const CompletionBatch = struct {
    duration: DurationBatch = .{},
    queue_wait: DurationBatch = .{},
    completion_latency: DurationBatch = .{},
    successes: u64 = 0,
    rcodes: [RCODE_BUCKET_COUNT]u64 = @splat(0),
};
