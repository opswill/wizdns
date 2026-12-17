// src/observability/metrics_json_upstreams.zig - JSON upstream sections

const std = @import("std");
const metrics = @import("metrics.zig");
const json_writer = @import("metrics_json_writer.zig");

const writeJsonString = json_writer.writeJsonString;
const formatPercentCompact = json_writer.formatPercentCompact;

pub fn writeUpstreamsJson(snapshot: metrics.MetricsSnapshot, writer: anytype) !void {
    try writer.writeAll(",\"upstreams\":{");
    for (snapshot.upstreams, 0..) |upstream, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writeUpstreamJson(upstream, writer);
    }
    try writer.writeAll("}");

    try writer.writeAll(",\"upstream_groups\":{");
    for (snapshot.upstream_groups, 0..) |group, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writeUpstreamGroupJson(group, writer);
    }
    try writer.writeAll("}");
}

fn writeUpstreamJson(upstream: metrics.UpstreamSnapshot, writer: anytype) !void {
    try writeJsonString(writer, upstream.name);
    try writer.writeAll(":{");
    try writer.writeAll("\"protocol\":");
    try writeJsonString(writer, upstream.protocol);
    const success_rate = if (upstream.requests_total == 0)
        0.0
    else
        @as(f64, @floatFromInt(upstream.success_total)) / @as(f64, @floatFromInt(upstream.requests_total));
    const avg_latency_ms = averageMs(upstream.request_duration);
    const avg_lane_queue_wait_ms = averageMs(upstream.lane_queue_wait);
    const avg_lane_completion_latency_ms = averageMs(upstream.lane_completion_latency);
    var success_rate_buf: [16]u8 = undefined;
    const success_rate_text = try formatPercentCompact(&success_rate_buf, success_rate);
    try writer.print(",\"queries\":{d},\"success_total\":{d},\"failures_total\":{d},\"timeout_total\":{d},\"canceled_total\":{d},\"success_rate\":", .{
        upstream.requests_total,
        upstream.success_total,
        upstream.failures_total,
        upstream.timeout_total,
        upstream.canceled_total,
    });
    try writeJsonString(writer, success_rate_text);
    try writer.print(",\"quic_native_capacity_bytes\":{d},\"quic_native_used_bytes\":{d},\"quic_native_rejected\":{d}", .{ upstream.quic_native_capacity_bytes, upstream.quic_native_used_bytes, upstream.quic_native_rejected });
    try writer.print(",\"avg_latency_ms\":{d:.3},\"latency_ewma_ms\":{d:.3},\"lane_queue_wait_avg_ms\":{d:.3},\"lane_queue_wait_count\":{d},\"lane_completion_latency_avg_ms\":{d:.3},\"lane_completion_latency_count\":{d},\"inflight\":{d},\"target_concurrency\":{d},\"budget_rejected_total\":{d},\"transport_connection_budget_target\":{d},\"transport_peer_capacity_known_lanes\":{d},\"transport_peer_capacity_ready_lanes\":{d},\"transport_peer_stream_capacity_total\":{d},\"timeout_ratio_percent\":{d:.2},\"error_ratio_percent\":{d:.2},\"fd_quota_exceeded_total\":{d},\"system_fd_quota_exceeded_total\":{d},\"socket_buffer_exhausted_total\":{d},\"allocator_out_of_memory_total\":{d},\"upstream_overload_total\":{d},\"other_error_total\":{d},\"penalty_ms\":{d},\"circuit\":", .{
        avg_latency_ms,
        upstream.latency_ewma_ms,
        avg_lane_queue_wait_ms,
        upstream.lane_queue_wait.count,
        avg_lane_completion_latency_ms,
        upstream.lane_completion_latency.count,
        upstream.inflight,
        upstream.target_concurrency,
        upstream.budget_rejected_total,
        upstream.transport_connection_budget_target,
        upstream.transport_peer_capacity_known_lanes,
        upstream.transport_peer_capacity_ready_lanes,
        upstream.transport_peer_stream_capacity_total,
        @as(f64, @floatFromInt(upstream.timeout_ratio_x10000)) / 100.0,
        @as(f64, @floatFromInt(upstream.error_ratio_x10000)) / 100.0,
        upstream.fd_quota_exceeded_total,
        upstream.system_fd_quota_exceeded_total,
        upstream.socket_buffer_exhausted_total,
        upstream.allocator_out_of_memory_total,
        upstream.upstream_overload_total,
        upstream.other_error_total,
        upstream.penalty_ms,
    });
    try writeJsonString(writer, upstream.circuit_state.asString());
    try writer.writeAll(",\"runtime\":{\"state\":");
    try writeJsonString(writer, upstream.runtime_state.asString());
    try writer.print(",\"generation\":{d},\"driver_count\":{d},\"lane_count\":{d},\"inflight\":{d},\"last_used_seconds\":{d:.6},\"warm_total\":{d},\"create_fail_total\":{d},\"pressure_count\":{d}", .{
        upstream.runtime_generation,
        upstream.runtime_driver_count,
        upstream.runtime_lane_count,
        upstream.inflight,
        @as(f64, @floatFromInt(upstream.runtime_last_used_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s)),
        upstream.runtime_warm_total,
        upstream.runtime_create_fail_total,
        upstream.runtime_pressure_count,
    });
    try writer.writeAll(",\"wait\":");
    try @import("metrics_wait_json.zig").write(upstream.runtime_wait, writer);
    try writer.writeAll("}");
    try writer.print(",\"circuit_open_total\":{d},\"connection_reuse_total\":{d},\"responses_by_rcode\":{{", .{
        upstream.circuit_open_total,
        upstream.connection_reuse_total,
    });
    for (upstream.responses_by_rcode, 0..) |count, rcode_idx| {
        if (rcode_idx != 0) try writer.writeAll(",");
        try writeJsonString(writer, @as(metrics.RcodeBucket, @fromBackingInt(@intCast(rcode_idx))).asString());
        try writer.print(":{d}", .{count});
    }
    try writer.writeAll("}}");
}

fn writeUpstreamGroupJson(group: metrics.UpstreamGroupSnapshot, writer: anytype) !void {
    try writeJsonString(writer, group.name);
    try writer.writeAll(":{");
    try writer.writeAll("\"strategy\":");
    try writeJsonString(writer, group.strategy);
    try writer.print(",\"requests\":{d}", .{group.requests_total});
    if (std.mem.eql(u8, group.strategy, "race")) {
        try writer.print(",\"race\":{{\"submitted\":{d},\"canceled\":{d},\"winners\":{d},\"winner_index_sum\":{d},\"member_count_sum\":{d},\"last_parallelism\":{d}}}", .{
            group.race_submitted_total,
            group.race_canceled_total,
            group.race_winner_total,
            group.race_winner_index_sum,
            group.race_member_count_sum,
            group.race_last_parallelism,
        });
    }
    try writer.writeAll(",\"members\":{");
    for (group.members, 0..) |member, member_idx| {
        if (member_idx != 0) try writer.writeAll(",");
        try writeJsonString(writer, member.name);
        try writer.print(":{d}", .{member.selected_total});
    }
    try writer.writeAll("}}");
}

fn averageMs(snapshot: metrics.DurationHistogramSnapshot) f64 {
    if (snapshot.count == 0) return 0.0;
    return (@as(f64, @floatFromInt(snapshot.sum_ns)) / @as(f64, @floatFromInt(std.time.ns_per_ms))) /
        @as(f64, @floatFromInt(snapshot.count));
}
