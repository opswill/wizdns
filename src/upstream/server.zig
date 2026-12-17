// Upstream server dispatch, resolver lifecycle and metrics.
const std = @import("std");
const async_operation = @import("async_operation.zig");
const ProtocolResolver = @import("resolver/resolver.zig").ProtocolResolver;
const logger = @import("../observability/logger.zig");
const metrics_lib = @import("../observability/metrics.zig");

const SCOPE = "upstream.server";

pub const Server = struct {
    name: []const u8,
    allocator: std.mem.Allocator,
    resolver: ProtocolResolver,

    pub fn snapshotMetrics(self: *Server) metrics_lib.UpstreamSnapshot {
        const resolver_snapshot = self.resolver.snapshotMetrics();
        return .{
            .name = self.name,
            .protocol = resolver_snapshot.protocol,
            .requests_total = resolver_snapshot.requests_total,
            .responses_by_rcode = resolver_snapshot.responses_by_rcode,
            .request_duration = .{
                .counts = resolver_snapshot.request_duration_counts,
                .sum_ns = resolver_snapshot.request_duration_sum_ns,
                .count = resolver_snapshot.request_duration_count,
            },
            .lane_queue_wait = .{
                .counts = resolver_snapshot.lane_queue_wait_counts,
                .sum_ns = resolver_snapshot.lane_queue_wait_sum_ns,
                .count = resolver_snapshot.lane_queue_wait_count,
            },
            .lane_completion_latency = .{
                .counts = resolver_snapshot.lane_completion_latency_counts,
                .sum_ns = resolver_snapshot.lane_completion_latency_sum_ns,
                .count = resolver_snapshot.lane_completion_latency_count,
            },
            .latency_ewma_ms = resolver_snapshot.latency_ewma_ms,
            .inflight = resolver_snapshot.inflight,
            .quic_native_capacity_bytes = resolver_snapshot.quic_native_capacity_bytes,
            .quic_native_used_bytes = resolver_snapshot.quic_native_used_bytes,
            .quic_native_rejected = resolver_snapshot.quic_native_rejected,
            .target_concurrency = resolver_snapshot.target_concurrency,
            .budget_rejected_total = resolver_snapshot.budget_rejected_total,
            .failures_total = resolver_snapshot.failures_total,
            .success_total = resolver_snapshot.success_total,
            .canceled_total = resolver_snapshot.canceled_total,
            .penalty_ms = resolver_snapshot.penalty_ms,
            .circuit_state = switch (resolver_snapshot.circuit_state) {
                .closed => .closed,
                .half_open => .half_open,
                .open => .open,
            },
            .circuit_open_total = resolver_snapshot.circuit_open_total,
            .timeout_total = resolver_snapshot.timeout_total,
            .timeout_ratio_x10000 = resolver_snapshot.timeout_ratio_x10000,
            .error_ratio_x10000 = resolver_snapshot.error_ratio_x10000,
            .fd_quota_exceeded_total = resolver_snapshot.fd_quota_exceeded_total,
            .system_fd_quota_exceeded_total = resolver_snapshot.system_fd_quota_exceeded_total,
            .socket_buffer_exhausted_total = resolver_snapshot.socket_buffer_exhausted_total,
            .allocator_out_of_memory_total = resolver_snapshot.allocator_out_of_memory_total,
            .upstream_overload_total = resolver_snapshot.upstream_overload_total,
            .other_error_total = resolver_snapshot.other_error_total,
            .connection_reuse_total = resolver_snapshot.connection_reuse_total,
            .runtime_state = switch (resolver_snapshot.runtime_state) {
                .cold => .cold,
                .warm => .warm,
                .hot => .hot,
                .draining => .draining,
            },
            .runtime_generation = resolver_snapshot.runtime_generation,
            .runtime_driver_count = resolver_snapshot.runtime_driver_count,
            .runtime_lane_count = resolver_snapshot.runtime_lane_count,
            .runtime_last_used_ns = resolver_snapshot.runtime_last_used_ns,
            .runtime_wait = resolver_snapshot.runtime_wait,
            .runtime_warm_total = resolver_snapshot.runtime_warm_total,
            .runtime_create_fail_total = resolver_snapshot.runtime_create_fail_total,
            .runtime_pressure_count = resolver_snapshot.runtime_pressure_count,
            .transport_connection_budget_target = resolver_snapshot.transport_connection_budget_target,
            .transport_peer_capacity_known_lanes = resolver_snapshot.transport_peer_capacity_known_lanes,
            .transport_peer_capacity_ready_lanes = resolver_snapshot.transport_peer_capacity_ready_lanes,
            .transport_peer_stream_capacity_total = resolver_snapshot.transport_peer_stream_capacity_total,
        };
    }

    pub fn deinit(self: *Server) void {
        self.resolver.deinit();
    }

    pub fn submitAsync(self: *Server, req: async_operation.AsyncSubmitRequest) !async_operation.AsyncOperation {
        if (logger.wouldLog(.debug)) {
            logger.debugWithId(SCOPE, &req.request_id, "Server async submit: server={s}, domain={s}, qtype={d}", .{ self.name, req.name, req.qtype });
        }
        return self.resolver.submitRuntimeAsync(req);
    }
};
