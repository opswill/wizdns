// upstream/resolver/snapshot.zig - ProtocolResolver metrics snapshot assembly

const std = @import("std");
const alpn = @import("../../wire/mod.zig").alpn;
const platform = @import("../../platform/mod.zig");
const metrics_atomic = @import("../../observability/metrics_atomic.zig");
const resolver_metrics = @import("metrics.zig");
const circuit = @import("circuit.zig");
const lane_primitives = @import("lanes.zig");

const compat_time = platform.compat.time;

const RCODE_BUCKET_COUNT: usize = resolver_metrics.RCODE_BUCKET_COUNT;
const DURATION_BUCKET_COUNT: usize = resolver_metrics.DURATION_BUCKET_COUNT;

pub fn snapshot(self: anytype) resolver_metrics.MetricsSnapshot {
    // Auto prepares every candidate, even when a stream protocol is preferred.
    const config = &self.protocol_config;
    const uses_quic = switch (config.protocol) {
        .doq, .doh3 => true,
        .doh => if (config.tls_config) |tls| alpn.listenerDohSupportsH3(tls.alpn_protocols) else false,
        else => false,
    };
    const native_storage = if (uses_quic) self.runtime_objects else null;
    var connection_reuse_total: u64 = 0;
    var runtime_capacity: lane_primitives.RuntimeCapacitySnapshot = .{};
    var runtime_driver_count: usize = 0;
    if (self.async_drivers) |drivers| {
        runtime_driver_count = drivers.len;
        if (self.runtime_lanes.len != 0) {
            for (self.runtime_lanes) |*lane| connection_reuse_total += lane.cached_connection_reuse_total.load(.acquire);
            runtime_capacity = lane_primitives.snapshotRuntimeCapacity(self.runtime_lanes, @min(drivers.len, self.runtime_lanes.len));
        } else {
            // No owner has started; constructor-owned drivers are still stable.
            for (drivers) |driver| connection_reuse_total += driver.metrics().connection_reuse_total;
        }
    }

    const resolver_inflight = self.resolver_inflight_count.load(.acquire);
    const requests_total = self.requests_total.load(.monotonic);
    const timeout_total = self.timeout_total.load(.monotonic);
    const failures_total = self.failures_total.load(.monotonic);
    const non_timeout_error_total = failures_total -| timeout_total;

    const runtime_state: resolver_metrics.RuntimeState = if (self.runtime_gate.isClosed())
        .draining
    else if (runtime_driver_count == 0)
        .cold
    else if (resolver_inflight != 0 or self.runtime_gate.users() != 0)
        .hot
    else
        .warm;

    const now_ns = compat_time.monotonicNs();
    const last_used_ns = self.runtime_last_used_ns.load(.monotonic);
    const runtime_idle_ns = if (last_used_ns == 0) 0 else now_ns -| last_used_ns;

    return .{
        .protocol = self.display_protocol_type.toString(),
        .requests_total = requests_total,
        .responses_by_rcode = metrics_atomic.loadAtomicArray(RCODE_BUCKET_COUNT, &self.responses_by_rcode),
        .request_duration_counts = metrics_atomic.loadAtomicArray(DURATION_BUCKET_COUNT, &self.request_duration_counts),
        .request_duration_sum_ns = self.request_duration_sum_ns.load(.monotonic),
        .request_duration_count = self.request_duration_count.load(.monotonic),
        .lane_queue_wait_counts = metrics_atomic.loadAtomicArray(DURATION_BUCKET_COUNT, &self.lane_queue_wait_counts),
        .lane_queue_wait_sum_ns = self.lane_queue_wait_sum_ns.load(.monotonic),
        .lane_queue_wait_count = self.lane_queue_wait_count.load(.monotonic),
        .lane_completion_latency_counts = metrics_atomic.loadAtomicArray(DURATION_BUCKET_COUNT, &self.lane_completion_latency_counts),
        .lane_completion_latency_sum_ns = self.lane_completion_latency_sum_ns.load(.monotonic),
        .lane_completion_latency_count = self.lane_completion_latency_count.load(.monotonic),
        .success_total = self.success_total.load(.monotonic),
        .failures_total = failures_total,
        .timeout_total = timeout_total,
        .canceled_total = self.canceled_total.load(.monotonic),
        .timeout_ratio_x10000 = if (requests_total == 0) 0 else @intCast(@min(@as(u64, std.math.maxInt(u32)), (timeout_total * 10000) / requests_total)),
        .error_ratio_x10000 = if (requests_total == 0) 0 else @intCast(@min(@as(u64, std.math.maxInt(u32)), (non_timeout_error_total * 10000) / requests_total)),
        .fd_quota_exceeded_total = self.fd_quota_exceeded_total.load(.monotonic),
        .system_fd_quota_exceeded_total = self.system_fd_quota_exceeded_total.load(.monotonic),
        .socket_buffer_exhausted_total = self.socket_buffer_exhausted_total.load(.monotonic),
        .allocator_out_of_memory_total = self.allocator_out_of_memory_total.load(.monotonic),
        .upstream_overload_total = self.upstream_overload_total.load(.monotonic),
        .other_error_total = self.other_error_total.load(.monotonic),
        .latency_ewma_ms = @as(f64, @floatFromInt((self.latency_ewma_x1024.load(.acquire) -| 1))) / 1024.0,
        .penalty_ms = self.penalty_ms.load(.acquire),
        .inflight = resolver_inflight,
        .quic_native_capacity_bytes = if (native_storage) |storage| storage.quic_memory.limit_bytes else 0,
        .quic_native_used_bytes = if (native_storage) |storage| storage.quic_memory.used_bytes.load(.monotonic) else 0,
        .quic_native_rejected = if (native_storage) |storage| storage.quic_memory.rejected.load(.monotonic) else 0,
        .target_concurrency = self.query_limit,
        .budget_rejected_total = self.transport_budget_rejected_total.load(.monotonic),
        .circuit_state = circuit.state(&self.circuit_open_until_ns, &self.circuit_half_open_inflight, now_ns),
        .circuit_open_total = self.circuit_open_total.load(.monotonic),
        .connection_reuse_total = connection_reuse_total,
        .runtime_state = runtime_state,
        .runtime_generation = self.runtime_generation.load(.monotonic),
        .runtime_driver_count = runtime_driver_count,
        .runtime_lane_count = self.runtime_lanes.len,
        .runtime_last_used_ns = last_used_ns,
        .runtime_idle_ns = runtime_idle_ns,
        .runtime_wait = self.runtime_wait.snapshot(),
        .runtime_warm_total = self.runtime_warm_total.load(.monotonic),
        .runtime_create_fail_total = self.runtime_create_fail_total.load(.monotonic),
        .runtime_pressure_count = self.runtime_pressure_count.load(.monotonic),
        .transport_connection_budget_target = runtime_capacity.active_lanes,
        .transport_peer_capacity_known_lanes = runtime_capacity.peer_capacity_known_lanes,
        .transport_peer_capacity_ready_lanes = runtime_capacity.ready_lanes,
        .transport_peer_stream_capacity_total = runtime_capacity.peer_stream_capacity_total,
    };
}
