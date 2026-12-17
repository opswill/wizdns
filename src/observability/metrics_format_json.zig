// Metrics JSON formatter.

const metrics = @import("metrics.zig");
const json_cache = @import("metrics_json_cache.zig");
const json_writer = @import("metrics_json_writer.zig");
const json_server = @import("metrics_json_server.zig");
const json_upstreams = @import("metrics_json_upstreams.zig");
const platform = @import("../platform/mod.zig");

const writeJsonString = json_writer.writeJsonString;

pub fn formatJson(snapshot: metrics.MetricsSnapshot, writer: anytype) !void {
    try writer.writeAll("{");
    try json_server.writeServerJson(snapshot, writer);
    try writer.writeAll(",\"management\":{\"wait\":");
    try @import("metrics_wait_json.zig").write(snapshot.management_wait, writer);
    try writer.writeAll("}");
    try writer.print(",\"logger\":{{\"enabled\":{s},\"queue_capacity\":{d},\"queue_depth\":{d},\"queue_high_water\":{d},\"queue_slot_bytes\":{d},\"queue_bytes\":{d},\"dropped_debug_total\":{d},\"dropped_info_total\":{d},\"dropped_warn_total\":{d},\"dropped_error_total\":{d},\"slow_sink_total\":{d},\"sink_write_error_total\":{d}}}", .{
        if (snapshot.logger.enabled) "true" else "false",
        snapshot.logger.queue_capacity,
        snapshot.logger.queue_depth,
        snapshot.logger.queue_high_water,
        snapshot.logger.queue_slot_bytes,
        snapshot.logger.queue_bytes,
        snapshot.logger.dropped_debug_total,
        snapshot.logger.dropped_info_total,
        snapshot.logger.dropped_warn_total,
        snapshot.logger.dropped_error_total,
        snapshot.logger.slow_sink_total,
        snapshot.logger.sink_write_error_total,
    });

    try writer.writeAll(",\"dns\":{");
    const queries_per_second = if (snapshot.server.uptime_seconds == 0)
        0.0
    else
        @as(f64, @floatFromInt(snapshot.dns.requests_total)) / @as(f64, @floatFromInt(snapshot.server.uptime_seconds));
    try writer.print("\"total_queries\":{d},\"total_responses\":{d},\"queries_per_second\":{d:.3}", .{ snapshot.dns.requests_total, snapshot.dns.responses_total, queries_per_second });

    try writer.writeAll(",\"top_qtypes\":{");
    for (snapshot.dns.requests_by_qtype, 0..) |count, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writeJsonString(writer, @as(metrics.QtypeBucket, @fromBackingInt(@intCast(idx))).asString());
        try writer.print(":{d}", .{count});
    }
    try writer.writeAll("}");

    try writer.writeAll(",\"top_rcodes\":{");
    for (snapshot.dns.responses_by_rcode, 0..) |count, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writeJsonString(writer, @as(metrics.RcodeBucket, @fromBackingInt(@intCast(idx))).asString());
        try writer.print(":{d}", .{count});
    }
    try writer.writeAll("}");

    try writer.writeAll(",\"top_domains\":[");
    for (snapshot.top_domains, 0..) |entry, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writer.writeAll("{");
        try writer.print("\"rank\":{d},\"domain\":", .{entry.rank});
        try writeJsonString(writer, entry.domain);
        try writer.print(",\"queries\":{d}", .{entry.queries});
        try writer.writeAll("}");
    }
    try writer.writeAll("]}");

    try writer.writeAll(",\"listeners\":{");
    for (snapshot.listeners, 0..) |listener, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writeJsonString(writer, listener.name);
        try writer.writeAll(":{");
        try writer.writeAll("\"protocol\":");
        try writeJsonString(writer, listener.protocol);
        try writer.writeAll(",\"address\":");
        try writeJsonString(writer, listener.address);
        try writer.print(",\"port\":{d},\"requests\":{d},\"responses\":{d}", .{ listener.port, listener.requests, listener.responses });
        try writer.print(",\"runtime_generation\":{d}", .{listener.runtime_generation});
        if (listener.runtime) |runtime| {
            try writer.print(",\"inflight\":{d}", .{runtime.inflight_jobs});
        }
        try writer.print(",\"connections_active\":{d},\"connections_peak\":{d}", .{ listener.connections_active, listener.connections_peak });

        try writer.writeAll(",\"requests_by_family\":{");
        for (listener.requests_by_family, 0..) |count, family_idx| {
            if (family_idx != 0) try writer.writeAll(",");
            try writeJsonString(writer, @as(metrics.AddressFamily, @fromBackingInt(@intCast(family_idx))).asString());
            try writer.print(":{d}", .{count});
        }
        try writer.writeAll("}");

        try writer.writeAll(",\"requests_by_qtype\":{");
        for (listener.requests_by_qtype, 0..) |count, qtype_idx| {
            if (qtype_idx != 0) try writer.writeAll(",");
            try writeJsonString(writer, @as(metrics.QtypeBucket, @fromBackingInt(@intCast(qtype_idx))).asString());
            try writer.print(":{d}", .{count});
        }
        try writer.writeAll("}");

        try writer.writeAll(",\"responses_by_rcode\":{");
        for (listener.responses_by_rcode, 0..) |count, rcode_idx| {
            if (rcode_idx != 0) try writer.writeAll(",");
            try writeJsonString(writer, @as(metrics.RcodeBucket, @fromBackingInt(@intCast(rcode_idx))).asString());
            try writer.print(":{d}", .{count});
        }
        try writer.writeAll("}");

        try writer.writeAll(",\"connections\":{");
        try writer.print("\"active\":{d},\"total\":{d},\"peak\":{d},\"close_reasons\":", .{ listener.connections_active, listener.connections_total, listener.connections_peak });
        try writer.writeAll("{");
        for (listener.close_reasons, 0..) |count, reason_idx| {
            if (reason_idx != 0) try writer.writeAll(",");
            try writeJsonString(writer, @as(metrics.ListenerCloseReason, @fromBackingInt(@intCast(reason_idx))).asString());
            try writer.print(":{d}", .{count});
        }
        try writer.writeAll("}");
        if (listener.runtime) |runtime| {
            try writer.writeAll(",\"runtime\":{");
            try writer.writeAll("\"wait\":");
            try @import("metrics_wait_json.zig").write(runtime.wait, writer);
            try writer.writeAll(",");
            try writer.print("\"active_units\":{d},\"inflight_jobs\":{d},\"wakeups\":{d},\"admission_hard_active_units\":{d},\"admission_hard_result_queue\":{d},\"admission_rejected_connections\":{d},\"admission_rejected_ingress_queue\":{d},\"admission_rejected_result_queue\":{d},\"ingress_queue_depth\":{d},\"ingress_queue_peak\":{d},\"ingress_queue_dropped\":{d},\"ingress_queue_max_len\":{d},\"ingress_queue_oldest_age_ms\":{d},\"result_queue_depth\":{d},\"result_queue_peak\":{d},\"result_queue_dropped\":{d},\"result_queue_max_len\":{d},\"result_queue_oldest_age_ms\":{d},\"packet_buffer_allocated\":{d},\"packet_buffer_bytes\":{d}", .{
                runtime.active_units,
                runtime.inflight_jobs,
                runtime.wakeups,
                runtime.admission_hard_active_units,
                runtime.admission_hard_result_queue,
                runtime.admission_rejected_connections,
                runtime.admission_rejected_ingress_queue,
                runtime.admission_rejected_result_queue,
                runtime.ingress_queue_depth,
                runtime.ingress_queue_peak,
                runtime.ingress_queue_dropped,
                runtime.ingress_queue_max_len,
                runtime.ingress_queue_oldest_age_ms,
                runtime.result_queue_depth,
                runtime.result_queue_peak,
                runtime.result_queue_dropped,
                runtime.result_queue_max_len,
                runtime.result_queue_oldest_age_ms,
                runtime.packet_buffer_allocated,
                runtime.packet_buffer_bytes,
            });
            try writer.print(",\"h2_stream_capacity\":{d},\"h2_stream_used\":{d},\"h2_stream_rejected\":{d}", .{ runtime.h2_stream_capacity, runtime.h2_stream_used, runtime.h2_stream_rejected });
            try writer.print(",\"quic_native_capacity_bytes\":{d},\"quic_native_used_bytes\":{d},\"quic_native_rejected\":{d}", .{ runtime.quic_native_capacity_bytes, runtime.quic_native_used_bytes, runtime.quic_native_rejected });
            try writer.print(",\"quic_stream_capacity\":{d},\"quic_stream_used\":{d},\"quic_stream_rejected\":{d}", .{ runtime.quic_stream_capacity, runtime.quic_stream_used, runtime.quic_stream_rejected });
            try writer.print(",\"quic_id_range_capacity\":{d},\"quic_id_range_used\":{d},\"quic_id_range_rejected\":{d}", .{ runtime.quic_id_range_capacity, runtime.quic_id_range_used, runtime.quic_id_range_rejected });
            try writer.writeAll("}");
        }
        try writer.writeAll("}");
        try writer.writeAll("}");
    }
    try writer.writeAll("}");

    try json_upstreams.writeUpstreamsJson(snapshot, writer);

    try writer.writeAll(",\"resources\":{");
    for (snapshot.resources, 0..) |resource, idx| {
        if (idx != 0) try writer.writeAll(",");
        var time_buf: [32]u8 = undefined;
        const last_update_time = if (resource.last_update_timestamp <= 0)
            "never"
        else
            platform.compat.time.formatEpochSecondsLocal(&time_buf, resource.last_update_timestamp) catch "invalid";
        try writeJsonString(writer, resource.name);
        try writer.writeAll(":{");
        try writer.writeAll("\"type\":");
        try writeJsonString(writer, resource.resource_type);
        try writer.writeAll(",\"format\":");
        try writeJsonString(writer, resource.format);
        try writer.writeAll(",\"status\":");
        try writeJsonString(writer, resource.status);
        try writer.print(",\"entries\":{d},\"snapshot_bytes\":{d},\"snapshot_memory_mb\":{d:.3},\"build_peak_bytes\":{d},\"build_peak_memory_mb\":{d:.3},\"reload_overlap_bytes\":{d},\"last_update_time\":", .{
            resource.entries,
            resource.snapshot_bytes,
            @as(f64, @floatFromInt(resource.snapshot_bytes)) / (1024.0 * 1024.0),
            resource.build_peak_bytes,
            @as(f64, @floatFromInt(resource.build_peak_bytes)) / (1024.0 * 1024.0),
            resource.reload_overlap_bytes,
        });
        try writeJsonString(writer, last_update_time);
        try writer.print(",\"snapshot_components\":{{\"container\":{d},\"matcher_core\":{d},\"matcher_index\":{d},\"string\":{d},\"regex\":{d},\"addr\":{d},\"rule\":{d},\"lookup_index\":{d}}}", .{
            resource.snapshot_container_bytes,
            resource.snapshot_matcher_core_bytes,
            resource.snapshot_matcher_index_bytes,
            resource.snapshot_string_bytes,
            resource.snapshot_regex_bytes,
            resource.snapshot_addr_bytes,
            resource.snapshot_rule_bytes,
            resource.snapshot_lookup_index_bytes,
        });
        try writer.print(",\"updates_ok\":{d},\"updates_error\":{d},\"pending_remote_refresh\":{s}", .{
            resource.updates_ok,
            resource.updates_error,
            if (resource.pending_remote_refresh) "true" else "false",
        });
        try writer.writeAll("}");
    }
    try writer.writeAll("}");

    try json_cache.writeCacheJson(snapshot, writer);

    if (snapshot.refresh) |refresh| {
        try writer.print(",\"refresh\":{{\"queue_depth\":{d},\"active\":{d},\"queue_total\":{d},\"processed_total\":{d},\"rejected_total\":{d},\"coalesced_total\":{d}}}", .{
            refresh.queue_depth,
            refresh.active,
            refresh.queue_total,
            refresh.processed_total,
            refresh.rejected_total,
            refresh.coalesced_total,
        });
    }

    try writer.writeAll(",\"rules\":{");
    try writer.print("\"total_evaluations\":{d},\"total_matched\":{d},", .{
        snapshot.rules.evaluations_request + snapshot.rules.evaluations_response,
        snapshot.rules.matched_request + snapshot.rules.matched_response,
    });
    try writer.writeAll("\"evaluations\":{");
    try writer.print("\"request\":{d},\"response\":{d}", .{ snapshot.rules.evaluations_request, snapshot.rules.evaluations_response });
    try writer.writeAll("},\"matched\":{");
    try writer.print("\"request\":{d},\"response\":{d}", .{ snapshot.rules.matched_request, snapshot.rules.matched_response });
    try writer.writeAll("},\"no_match\":{");
    try writer.print("\"request\":{d},\"response\":{d}", .{ snapshot.rules.no_match_request, snapshot.rules.no_match_response });
    try writer.writeAll("},\"per_rule\":[");
    for (snapshot.rules.hits, 0..) |rule_hit, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writer.writeAll("{");
        try writer.print("\"index\":{d},\"name\":", .{rule_hit.index});
        try writeJsonString(writer, rule_hit.name);
        try writer.print(",\"hits\":{d}", .{rule_hit.hits});
        try writer.writeAll("}");
    }
    try writer.writeAll("]}");

    try writer.writeAll(",\"actions\":{");
    try writer.print("\"forward\":{d},\"reject\":{d},\"drop\":{d},\"reply\":{d},\"modify\":{d},\"continue\":{d}", .{ snapshot.actions.forward, snapshot.actions.reject, snapshot.actions.drop, snapshot.actions.reply, snapshot.actions.modify, snapshot.actions.continue_count });
    try writer.writeAll(",\"forward_by_upstream\":{");
    for (snapshot.actions.forward_by_upstream, 0..) |forward, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writeJsonString(writer, forward.name);
        try writer.print(":{d}", .{forward.total});
    }
    try writer.writeAll("},\"reject_by_rcode\":{");
    for (snapshot.actions.reject_by_rcode, 0..) |count, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writeJsonString(writer, @as(metrics.RcodeBucket, @fromBackingInt(@intCast(idx))).asString());
        try writer.print(":{d}", .{count});
    }
    try writer.writeAll("}}");

    try writer.writeAll("}");
}
