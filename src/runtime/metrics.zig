// Runtime metrics.

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const wait_metrics = @import("wait_metrics.zig");

pub const QueueMetrics = struct {
    depth: usize = 0,
    peak: usize = 0,
    dropped: usize = 0,
    max_len: usize = 0,
    oldest_age_ms: u32 = 0,

    /// Capacity depends on shared storage, and the peak tracks the highest observed depth.
    pub fn addActivity(self: *QueueMetrics, queue: QueueMetrics) void {
        self.depth += queue.depth;
        self.peak = @max(self.peak, queue.peak);
        self.dropped += queue.dropped;
        self.oldest_age_ms = @max(self.oldest_age_ms, queue.oldest_age_ms);
    }
};

pub fn queueAgeMs(enqueued_ns: u64) u32 {
    const elapsed_ns = @import("../platform/mod.zig").compat.time.monotonicNs() -| enqueued_ns;
    return @intCast(@min(elapsed_ns / std.time.ns_per_ms, std.math.maxInt(u32)));
}

pub const RuntimeMetricsSnapshot = struct {
    active_units: usize = 0,
    inflight_jobs: usize = 0,
    wakeups: u64 = 0,
    wait: wait_metrics.Snapshot = .{},
    admission_hard_active_units: usize = 0,
    admission_hard_result_queue: usize = 0,
    admission_rejected_connections: u64 = 0,
    admission_rejected_ingress_queue: u64 = 0,
    admission_rejected_result_queue: u64 = 0,
    queue: QueueMetrics = .{},
};

pub const RuntimeMetrics = struct {
    report_query_capacity: bool = true,
    active_units: std.atomic.Value(usize) = .init(0),
    inflight_jobs: std.atomic.Value(usize) = .init(0),
    wakeups: compat_atomic.Value(u64) = .init(0),
    wait: wait_metrics.WaitMetrics = .{},
    admission_hard_active_units: std.atomic.Value(usize) = .init(0),
    admission_hard_result_queue: std.atomic.Value(usize) = .init(0),
    admission_rejected_connections: compat_atomic.Value(u64) = .init(0),
    admission_rejected_ingress_queue: compat_atomic.Value(u64) = .init(0),
    admission_rejected_result_queue: compat_atomic.Value(u64) = .init(0),

    pub fn noteActiveInc(self: *RuntimeMetrics) void {
        _ = self.active_units.fetchAdd(1, .monotonic);
    }

    pub fn noteActiveDec(self: *RuntimeMetrics) void {
        _ = self.active_units.fetchSub(1, .monotonic);
    }

    pub fn noteInflightInc(self: *RuntimeMetrics) void {
        _ = self.inflight_jobs.fetchAdd(1, .monotonic);
    }

    pub fn noteInflightDec(self: *RuntimeMetrics) void {
        _ = self.inflight_jobs.fetchSub(1, .monotonic);
    }

    pub fn noteWakeup(self: *RuntimeMetrics) void {
        _ = self.wakeups.fetchAdd(1, .monotonic);
    }

    pub fn noteAdmissionHardCaps(self: *RuntimeMetrics, active_units: usize, result_queue: usize) void {
        self.admission_hard_active_units.store(active_units, .release);
        self.admission_hard_result_queue.store(result_queue, .release);
    }

    pub fn noteAdmissionRejectedConnection(self: *RuntimeMetrics) void {
        _ = self.admission_rejected_connections.fetchAdd(1, .monotonic);
    }

    pub fn noteAdmissionRejectedIngressQueue(self: *RuntimeMetrics) void {
        _ = self.admission_rejected_ingress_queue.fetchAdd(1, .monotonic);
    }

    pub fn noteAdmissionRejectedResultQueue(self: *RuntimeMetrics) void {
        _ = self.admission_rejected_result_queue.fetchAdd(1, .monotonic);
    }

    pub fn snapshot(self: *const RuntimeMetrics, queue: QueueMetrics) RuntimeMetricsSnapshot {
        return .{
            .active_units = self.active_units.load(.monotonic),
            .inflight_jobs = self.inflight_jobs.load(.monotonic),
            .wakeups = self.wakeups.load(.monotonic),
            .wait = self.wait.snapshot(),
            .admission_hard_active_units = if (self.report_query_capacity) self.admission_hard_active_units.load(.monotonic) else 0,
            .admission_hard_result_queue = self.admission_hard_result_queue.load(.monotonic),
            .admission_rejected_connections = self.admission_rejected_connections.load(.monotonic),
            .admission_rejected_ingress_queue = self.admission_rejected_ingress_queue.load(.monotonic),
            .admission_rejected_result_queue = self.admission_rejected_result_queue.load(.monotonic),
            .queue = queue,
        };
    }
};

pub fn observePeak(counter: *std.atomic.Value(usize), value: usize) usize {
    var peak = counter.load(.monotonic);
    while (value > peak) {
        peak = counter.cmpxchgWeak(peak, value, .monotonic, .monotonic) orelse value;
    }
    return counter.load(.monotonic);
}
