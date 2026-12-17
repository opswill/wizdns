// observability/metrics_runtime_snapshot.zig - listener runtime snapshot adapters

const runtime_metrics = @import("../runtime/metrics.zig");

pub const ListenerRuntimeSnapshot = struct {
    active_units: usize = 0,
    inflight_jobs: usize = 0,
    wakeups: u64 = 0,
    wait: @import("../runtime/wait_metrics.zig").Snapshot = .{},
    admission_hard_active_units: usize = 0,
    admission_hard_result_queue: usize = 0,
    admission_rejected_connections: u64 = 0,
    admission_rejected_ingress_queue: u64 = 0,
    admission_rejected_result_queue: u64 = 0,
    ingress_queue_depth: usize = 0,
    ingress_queue_peak: usize = 0,
    ingress_queue_dropped: usize = 0,
    ingress_queue_max_len: usize = 0,
    ingress_queue_oldest_age_ms: u32 = 0,
    result_queue_depth: usize = 0,
    result_queue_peak: usize = 0,
    result_queue_dropped: usize = 0,
    result_queue_max_len: usize = 0,
    result_queue_oldest_age_ms: u32 = 0,
    packet_buffer_allocated: usize = 0,
    packet_buffer_bytes: usize = 0,
    h2_stream_capacity: usize = 0,
    h2_stream_used: usize = 0,
    h2_stream_rejected: u64 = 0,
    quic_native_capacity_bytes: usize = 0,
    quic_native_used_bytes: usize = 0,
    quic_native_rejected: u64 = 0,
    quic_stream_capacity: usize = 0,
    quic_stream_used: usize = 0,
    quic_stream_rejected: u64 = 0,
    quic_id_range_capacity: usize = 0,
    quic_id_range_used: usize = 0,
    quic_id_range_rejected: u64 = 0,
};

pub fn fromRuntimeMetricsSnapshot(snapshot: runtime_metrics.RuntimeMetricsSnapshot) ListenerRuntimeSnapshot {
    return .{
        .active_units = snapshot.active_units,
        .inflight_jobs = snapshot.inflight_jobs,
        .wakeups = snapshot.wakeups,
        .wait = snapshot.wait,
        .admission_hard_active_units = snapshot.admission_hard_active_units,
        .admission_hard_result_queue = snapshot.admission_hard_result_queue,
        .admission_rejected_connections = snapshot.admission_rejected_connections,
        .admission_rejected_ingress_queue = snapshot.admission_rejected_ingress_queue,
        .admission_rejected_result_queue = snapshot.admission_rejected_result_queue,
    };
}

pub fn fromRuntimeMetricsSnapshotWithQueues(
    snapshot: runtime_metrics.RuntimeMetricsSnapshot,
    ingress: runtime_metrics.QueueMetrics,
    result: runtime_metrics.QueueMetrics,
) ListenerRuntimeSnapshot {
    var metrics = fromRuntimeMetricsSnapshot(snapshot);
    metrics.ingress_queue_depth = ingress.depth;
    metrics.ingress_queue_peak = ingress.peak;
    metrics.ingress_queue_dropped = ingress.dropped;
    metrics.ingress_queue_max_len = ingress.max_len;
    metrics.ingress_queue_oldest_age_ms = ingress.oldest_age_ms;
    metrics.result_queue_depth = result.depth;
    metrics.result_queue_peak = result.peak;
    metrics.result_queue_dropped = result.dropped;
    metrics.result_queue_max_len = result.max_len;
    metrics.result_queue_oldest_age_ms = result.oldest_age_ms;
    return metrics;
}

pub const ListenerRuntimeSnapshotFn = *const fn (*anyopaque) ListenerRuntimeSnapshot;

pub fn mergeListenerRuntimeSnapshot(lhs: ListenerRuntimeSnapshot, rhs: ListenerRuntimeSnapshot) ListenerRuntimeSnapshot {
    var backend_calls = lhs.wait.backend_calls;
    for (&backend_calls, rhs.wait.backend_calls) |*count, other| count.* += other;
    var backend_instances = lhs.wait.backend_instances;
    var fallback_instances = lhs.wait.fallback_instances;
    for (&backend_instances, rhs.wait.backend_instances) |*count, other| count.* += other;
    for (&fallback_instances, rhs.wait.fallback_instances) |*count, other| count.* += other;
    var migrating_instances = lhs.wait.migrating_instances;
    var fallback_reasons = lhs.wait.fallback_reasons;
    for (&migrating_instances, rhs.wait.migrating_instances) |*count, other| count.* += other;
    for (&fallback_reasons, rhs.wait.fallback_reasons) |*count, other| count.* += other;
    return .{
        .active_units = lhs.active_units + rhs.active_units,
        .inflight_jobs = lhs.inflight_jobs + rhs.inflight_jobs,
        .wakeups = lhs.wakeups + rhs.wakeups,
        .wait = .{
            .backend_calls = backend_calls,
            .backend_instances = backend_instances,
            .fallback_instances = fallback_instances,
            .migrating_instances = migrating_instances,
            .fallback_reasons = fallback_reasons,
            .watches = lhs.wait.watches + rhs.wait.watches,
            .ready_objects = lhs.wait.ready_objects + rhs.wait.ready_objects,
            .retiring_watches = lhs.wait.retiring_watches + rhs.wait.retiring_watches,
            .calls = lhs.wait.calls + rhs.wait.calls,
            .ready_entries = lhs.wait.ready_entries + rhs.wait.ready_entries,
            .empty_returns = lhs.wait.empty_returns + rhs.wait.empty_returns,
            .errors = lhs.wait.errors + rhs.wait.errors,
            .fd_samples = lhs.wait.fd_samples + rhs.wait.fd_samples,
            .fd_peak = @max(lhs.wait.fd_peak, rhs.wait.fd_peak),
        },
        .admission_hard_active_units = lhs.admission_hard_active_units + rhs.admission_hard_active_units,
        .admission_hard_result_queue = lhs.admission_hard_result_queue + rhs.admission_hard_result_queue,
        .admission_rejected_connections = lhs.admission_rejected_connections + rhs.admission_rejected_connections,
        .admission_rejected_ingress_queue = lhs.admission_rejected_ingress_queue + rhs.admission_rejected_ingress_queue,
        .admission_rejected_result_queue = lhs.admission_rejected_result_queue + rhs.admission_rejected_result_queue,
        .ingress_queue_depth = lhs.ingress_queue_depth + rhs.ingress_queue_depth,
        .ingress_queue_peak = lhs.ingress_queue_peak + rhs.ingress_queue_peak,
        .ingress_queue_dropped = lhs.ingress_queue_dropped + rhs.ingress_queue_dropped,
        .ingress_queue_max_len = lhs.ingress_queue_max_len + rhs.ingress_queue_max_len,
        .ingress_queue_oldest_age_ms = @max(lhs.ingress_queue_oldest_age_ms, rhs.ingress_queue_oldest_age_ms),
        .result_queue_depth = lhs.result_queue_depth + rhs.result_queue_depth,
        .result_queue_peak = lhs.result_queue_peak + rhs.result_queue_peak,
        .result_queue_dropped = lhs.result_queue_dropped + rhs.result_queue_dropped,
        .result_queue_max_len = lhs.result_queue_max_len + rhs.result_queue_max_len,
        .result_queue_oldest_age_ms = @max(lhs.result_queue_oldest_age_ms, rhs.result_queue_oldest_age_ms),
        .packet_buffer_allocated = lhs.packet_buffer_allocated + rhs.packet_buffer_allocated,
        .packet_buffer_bytes = lhs.packet_buffer_bytes + rhs.packet_buffer_bytes,
        .h2_stream_capacity = lhs.h2_stream_capacity + rhs.h2_stream_capacity,
        .h2_stream_used = lhs.h2_stream_used + rhs.h2_stream_used,
        .h2_stream_rejected = lhs.h2_stream_rejected + rhs.h2_stream_rejected,
        .quic_native_capacity_bytes = lhs.quic_native_capacity_bytes + rhs.quic_native_capacity_bytes,
        .quic_native_used_bytes = lhs.quic_native_used_bytes + rhs.quic_native_used_bytes,
        .quic_native_rejected = lhs.quic_native_rejected + rhs.quic_native_rejected,
        .quic_stream_capacity = lhs.quic_stream_capacity + rhs.quic_stream_capacity,
        .quic_stream_used = lhs.quic_stream_used + rhs.quic_stream_used,
        .quic_stream_rejected = lhs.quic_stream_rejected + rhs.quic_stream_rejected,
        .quic_id_range_capacity = lhs.quic_id_range_capacity + rhs.quic_id_range_capacity,
        .quic_id_range_used = lhs.quic_id_range_used + rhs.quic_id_range_used,
        .quic_id_range_rejected = lhs.quic_id_range_rejected + rhs.quic_id_range_rejected,
    };
}
