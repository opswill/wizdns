// Prometheus text exposition formatter for runtime metrics snapshots.

const std = @import("std");
const metrics = @import("metrics.zig");
const wait_metrics = @import("../runtime/wait_metrics.zig");
const prom = @import("metrics_prometheus_writer.zig");

const PromLabel = prom.PromLabel;
const writePromHeader = prom.writePromHeader;
const writePromLabelString = prom.writePromLabelString;
const writePromMetric = prom.writePromMetric;
const writeDurationHistogram = prom.writeDurationHistogram;
const writeSizeHistogram = prom.writeSizeHistogram;

pub fn formatPrometheus(snapshot: metrics.MetricsSnapshot, writer: anytype) !void {
    var zig_version_buf: [32]u8 = undefined;
    const zig_version = try std.mem.print(&zig_version_buf, "{d}.{d}.{d}", .{ snapshot.server.zig_version_major, snapshot.server.zig_version_minor, snapshot.server.zig_version_patch });

    try writePromHeader(writer, "wizdns_info", "Build information", "gauge");
    try writer.writeAll("wizdns_info{version=\"");
    try writePromLabelString(writer, snapshot.server.version);
    try writer.writeAll("\",zig_version=\"");
    try writePromLabelString(writer, zig_version);
    try writer.writeAll("\",os=\"");
    try writePromLabelString(writer, snapshot.server.os);
    try writer.writeAll("\",arch=\"");
    try writePromLabelString(writer, snapshot.server.arch);
    try writer.writeAll("\"} 1\n");

    try writePromHeader(writer, "wizdns_uptime_seconds", "Process uptime in seconds", "gauge");
    try writer.print("wizdns_uptime_seconds {d}\n", .{snapshot.server.uptime_seconds});

    if (snapshot.process.available) {
        try writeProcessMetrics(writer, snapshot.process);
    }

    try writeSingleWaitMetrics(writer, "wizdns_management_runtime_", snapshot.management_wait, .{});
    try writeLoggerMetrics(writer, snapshot.logger);
    try writeDnsMetrics(writer, snapshot.dns);
    try writeListenerMetrics(writer, snapshot.listeners);
    try writeUpstreamMetrics(writer, snapshot.upstreams);
    try writeRuleAndActionMetrics(writer, snapshot.rules, snapshot.actions);

    if (snapshot.cache_packet) |cache| {
        try writeCacheMetrics(writer, "wizdns_cache_packet_", cache);
    }
    if (snapshot.cache_response) |cache| {
        try writeCacheMetrics(writer, "wizdns_cache_response_", cache);
    }

    try writeUpstreamGroupMetrics(writer, snapshot.upstream_groups);
    try writeResourceMetrics(writer, snapshot.resources);

    if (snapshot.refresh) |refresh| {
        try writeRefreshMetrics(writer, refresh);
    }
}

fn writeProcessMetrics(writer: anytype, process: anytype) !void {
    try writePromHeader(writer, "wizdns_process_resident_memory_bytes", "Resident set size", "gauge");
    try writer.print("wizdns_process_resident_memory_bytes {d}\n", .{process.resident_memory_bytes});
    try writePromHeader(writer, "wizdns_process_peak_resident_memory_bytes", "Peak resident set size over the process lifetime", "gauge");
    try writer.print("wizdns_process_peak_resident_memory_bytes {d}\n", .{process.peak_resident_memory_bytes});
    try writePromHeader(writer, "wizdns_process_virtual_memory_bytes", "Virtual memory size", "gauge");
    try writer.print("wizdns_process_virtual_memory_bytes {d}\n", .{process.virtual_memory_bytes});
    try writePromHeader(writer, "wizdns_process_open_fds", "Open file descriptors observed for the process", "gauge");
    try writer.print("wizdns_process_open_fds {d}\n", .{process.open_fd_count});
    try writePromHeader(writer, "wizdns_process_fd_limit", "Process file descriptor limits by scope", "gauge");
    try writer.print("wizdns_process_fd_limit{{scope=\"soft\"}} {d}\n", .{process.fd_soft_limit});
    try writer.print("wizdns_process_fd_limit{{scope=\"hard\"}} {d}\n", .{process.fd_hard_limit});
    try writePromHeader(writer, "wizdns_process_fd_utilization", "Current process file descriptor utilization against soft limit (0-10000)", "gauge");
    try writer.print("wizdns_process_fd_utilization {d}\n", .{process.fd_pressure_x10000});
    try writePromHeader(writer, "wizdns_process_threads", "Current process thread count", "gauge");
    try writer.print("wizdns_process_threads {d}\n", .{process.thread_count});
    try writePromHeader(writer, "wizdns_process_socket_resource_errors_total", "Process-scope socket resource errors by reason", "counter");
    try writer.print("wizdns_process_socket_resource_errors_total{{reason=\"fd_quota_exceeded\"}} {d}\n", .{process.socket_process_fd_quota_exceeded_total});
    try writer.print("wizdns_process_socket_resource_errors_total{{reason=\"system_fd_quota_exceeded\"}} {d}\n", .{process.socket_system_fd_quota_exceeded_total});
    try writer.print("wizdns_process_socket_resource_errors_total{{reason=\"socket_buffer_exhausted\"}} {d}\n", .{process.socket_resource_exhausted_total});
    try writePromHeader(writer, "wizdns_process_socket_feature_probe_total", "Socket feature probe results", "counter");
    try writer.print("wizdns_process_socket_feature_probe_total{{feature=\"reuseport\",result=\"enabled\"}} {d}\n", .{process.socket_reuseport_enabled_total});
    try writer.print("wizdns_process_socket_feature_probe_total{{feature=\"reuseport\",result=\"unsupported\"}} {d}\n", .{process.socket_reuseport_unsupported_total});
    try writer.print("wizdns_process_socket_feature_probe_total{{feature=\"reuseport\",result=\"failed\"}} {d}\n", .{process.socket_reuseport_failed_total});
    try writePromHeader(writer, "wizdns_process_cpu_seconds_total", "Accumulated process CPU time", "counter");
    try writer.print("wizdns_process_cpu_seconds_total{{mode=\"user\"}} {d:.6}\n", .{process.cpu_user_seconds_total});
    try writer.print("wizdns_process_cpu_seconds_total{{mode=\"system\"}} {d:.6}\n", .{process.cpu_system_seconds_total});
    try writePromHeader(writer, "wizdns_process_cpu_usage_percent_30s", "Average CPU usage over the recent 30 seconds", "gauge");
    try writer.print("wizdns_process_cpu_usage_percent_30s {d:.4}\n", .{process.cpu_usage_percent_30s});
    try writePromHeader(writer, "wizdns_process_logical_cpu_count", "Logical CPU count", "gauge");
    try writer.print("wizdns_process_logical_cpu_count {d}\n", .{process.logical_cpu_count});
}

fn writeLoggerMetrics(writer: anytype, log: anytype) !void {
    try writePromHeader(writer, "wizdns_logger_enabled", "Whether the logger is initialized", "gauge");
    try writer.print("wizdns_logger_enabled {d}\n", .{@intFromBool(log.enabled)});
    try writePromHeader(writer, "wizdns_logger_queue_capacity", "Async logger queue capacity", "gauge");
    try writer.print("wizdns_logger_queue_capacity {d}\n", .{log.queue_capacity});
    try writePromHeader(writer, "wizdns_logger_queue_depth", "Current async logger queue depth", "gauge");
    try writer.print("wizdns_logger_queue_depth {d}\n", .{log.queue_depth});
    try writePromHeader(writer, "wizdns_logger_queue_high_water", "High water mark of async logger queue depth", "gauge");
    try writer.print("wizdns_logger_queue_high_water {d}\n", .{log.queue_high_water});
    try writePromHeader(writer, "wizdns_logger_queue_slot_bytes", "Size of each async logger queue slot in bytes", "gauge");
    try writer.print("wizdns_logger_queue_slot_bytes {d}\n", .{log.queue_slot_bytes});
    try writePromHeader(writer, "wizdns_logger_queue_bytes", "Total async logger queue memory in bytes", "gauge");
    try writer.print("wizdns_logger_queue_bytes {d}\n", .{log.queue_bytes});
    try writePromHeader(writer, "wizdns_logger_dropped_total", "Dropped log messages by level", "counter");
    try writer.print("wizdns_logger_dropped_total{{level=\"debug\"}} {d}\n", .{log.dropped_debug_total});
    try writer.print("wizdns_logger_dropped_total{{level=\"info\"}} {d}\n", .{log.dropped_info_total});
    try writer.print("wizdns_logger_dropped_total{{level=\"warn\"}} {d}\n", .{log.dropped_warn_total});
    try writer.print("wizdns_logger_dropped_total{{level=\"error\"}} {d}\n", .{log.dropped_error_total});
    try writePromHeader(writer, "wizdns_logger_slow_sink_total", "Slow log sink flush count", "counter");
    try writer.print("wizdns_logger_slow_sink_total {d}\n", .{log.slow_sink_total});
    try writePromHeader(writer, "wizdns_logger_sink_write_error_total", "Log sink write error count", "counter");
    try writer.print("wizdns_logger_sink_write_error_total {d}\n", .{log.sink_write_error_total});
}

fn writeDnsMetrics(writer: anytype, dns: anytype) !void {
    try writePromHeader(writer, "wizdns_dns_requests_total", "Total DNS requests", "counter");
    try writer.print("wizdns_dns_requests_total {d}\n", .{dns.requests_total});

    try writePromHeader(writer, "wizdns_dns_requests_by_protocol_total", "Total DNS requests by protocol", "counter");
    for (dns.requests_by_protocol, 0..) |count, idx| {
        try writer.print("wizdns_dns_requests_by_protocol_total{{proto=\"{s}\"}} {d}\n", .{ @as(metrics.ListenerProtocol, @fromBackingInt(@intCast(idx))).asString(), count });
    }
    try writePromHeader(writer, "wizdns_dns_requests_by_family_total", "Total DNS requests by client address family", "counter");
    for (dns.requests_by_family, 0..) |count, idx| {
        try writer.print("wizdns_dns_requests_by_family_total{{family=\"{s}\"}} {d}\n", .{ @as(metrics.AddressFamily, @fromBackingInt(@intCast(idx))).asString(), count });
    }
    try writePromHeader(writer, "wizdns_dns_requests_by_qtype_total", "Total DNS requests by query type", "counter");
    for (dns.requests_by_qtype, 0..) |count, idx| {
        try writer.print("wizdns_dns_requests_by_qtype_total{{qtype=\"{s}\"}} {d}\n", .{ @as(metrics.QtypeBucket, @fromBackingInt(@intCast(idx))).asString(), count });
    }

    try writePromHeader(writer, "wizdns_dns_responses_total", "Total DNS responses by final rcode", "counter");
    for (dns.responses_by_rcode, 0..) |count, idx| {
        try writer.print("wizdns_dns_responses_total{{rcode=\"{s}\"}} {d}\n", .{ @as(metrics.RcodeBucket, @fromBackingInt(@intCast(idx))).asString(), count });
    }

    try writePromHeader(writer, "wizdns_dns_request_duration_seconds", "End-to-end request duration", "histogram");
    try writeDurationHistogram(writer, "wizdns_dns_request_duration_seconds", dns.request_duration, &.{});

    try writePromHeader(writer, "wizdns_dns_request_size_bytes", "DNS request size distribution", "histogram");
    try writeSizeHistogram(writer, "wizdns_dns_request_size_bytes", dns.request_size, &.{});
    try writePromHeader(writer, "wizdns_dns_response_size_bytes", "DNS response size distribution", "histogram");
    try writeSizeHistogram(writer, "wizdns_dns_response_size_bytes", dns.response_size, &.{});
}

fn listenerBaseLabels(listener: metrics.ListenerSnapshot) [2]PromLabel {
    return .{
        .{ .name = "listener", .value = listener.name },
        .{ .name = "protocol", .value = listener.protocol },
    };
}

fn writeListenerMetrics(writer: anytype, listeners: []const metrics.ListenerSnapshot) !void {
    if (listeners.len == 0) return;

    try writePromHeader(writer, "wizdns_listener_requests_total", "Requests per listener", "counter");
    for (listeners) |listener| {
        const labels = listenerBaseLabels(listener);
        try writePromMetric(writer, "wizdns_listener_requests_total", &labels, "{d}", .{listener.requests});
    }

    try writePromHeader(writer, "wizdns_listener_requests_by_family_total", "Requests per listener by address family", "counter");
    for (listeners) |listener| {
        for (listener.requests_by_family, 0..) |count, idx| {
            const labels = [_]PromLabel{
                .{ .name = "listener", .value = listener.name },
                .{ .name = "protocol", .value = listener.protocol },
                .{ .name = "family", .value = @as(metrics.AddressFamily, @fromBackingInt(@intCast(idx))).asString() },
            };
            try writePromMetric(writer, "wizdns_listener_requests_by_family_total", &labels, "{d}", .{count});
        }
    }

    try writePromHeader(writer, "wizdns_listener_requests_by_qtype_total", "Requests per listener by query type", "counter");
    for (listeners) |listener| {
        for (listener.requests_by_qtype, 0..) |count, idx| {
            const labels = [_]PromLabel{
                .{ .name = "listener", .value = listener.name },
                .{ .name = "protocol", .value = listener.protocol },
                .{ .name = "qtype", .value = @as(metrics.QtypeBucket, @fromBackingInt(@intCast(idx))).asString() },
            };
            try writePromMetric(writer, "wizdns_listener_requests_by_qtype_total", &labels, "{d}", .{count});
        }
    }

    try writePromHeader(writer, "wizdns_listener_responses_total", "Responses per listener by final rcode", "counter");
    for (listeners) |listener| {
        for (listener.responses_by_rcode, 0..) |count, idx| {
            const labels = [_]PromLabel{
                .{ .name = "listener", .value = listener.name },
                .{ .name = "protocol", .value = listener.protocol },
                .{ .name = "rcode", .value = @as(metrics.RcodeBucket, @fromBackingInt(@intCast(idx))).asString() },
            };
            try writePromMetric(writer, "wizdns_listener_responses_total", &labels, "{d}", .{count});
        }
    }

    try writePromHeader(writer, "wizdns_listener_request_duration_seconds", "Request duration per listener", "histogram");
    for (listeners) |listener| {
        const labels = listenerBaseLabels(listener);
        try writeDurationHistogram(writer, "wizdns_listener_request_duration_seconds", listener.request_duration, &labels);
    }

    try writePromHeader(writer, "wizdns_listener_connections_active", "Active listener connections", "gauge");
    for (listeners) |listener| {
        const labels = listenerBaseLabels(listener);
        try writePromMetric(writer, "wizdns_listener_connections_active", &labels, "{d}", .{listener.connections_active});
    }

    try writePromHeader(writer, "wizdns_listener_connections_total", "Total accepted listener connections", "counter");
    for (listeners) |listener| {
        const labels = listenerBaseLabels(listener);
        try writePromMetric(writer, "wizdns_listener_connections_total", &labels, "{d}", .{listener.connections_total});
    }

    try writePromHeader(writer, "wizdns_listener_connections_peak", "Peak active listener connections", "gauge");
    for (listeners) |listener| {
        const labels = listenerBaseLabels(listener);
        try writePromMetric(writer, "wizdns_listener_connections_peak", &labels, "{d}", .{listener.connections_peak});
    }

    try writePromHeader(writer, "wizdns_listener_connection_close_total", "Closed listener connections by reason", "counter");
    for (listeners) |listener| {
        for (listener.close_reasons, 0..) |count, idx| {
            const labels = [_]PromLabel{
                .{ .name = "listener", .value = listener.name },
                .{ .name = "protocol", .value = listener.protocol },
                .{ .name = "reason", .value = @as(metrics.ListenerCloseReason, @fromBackingInt(@intCast(idx))).asString() },
            };
            try writePromMetric(writer, "wizdns_listener_connection_close_total", &labels, "{d}", .{count});
        }
    }

    var any_runtime = false;
    for (listeners) |listener| {
        if (listener.runtime != null) {
            any_runtime = true;
            break;
        }
    }
    if (!any_runtime) return;

    inline for (.{
        .{ "wizdns_listener_inflight_queries", "Inflight queries per listener", "gauge", "inflight_jobs" },
        .{ "wizdns_listener_runtime_active_units", "Active listener runtime units", "gauge", "active_units" },
        .{ "wizdns_listener_runtime_wakeups_total", "Listener runtime wakeups", "counter", "wakeups" },
        .{ "wizdns_listener_runtime_hard_active_units", "Listener hard active unit limit", "gauge", "admission_hard_active_units" },
        .{ "wizdns_listener_runtime_hard_result_queue", "Listener hard result queue limit", "gauge", "admission_hard_result_queue" },
        .{ "wizdns_listener_runtime_rejected_connections_total", "Connections rejected by listener admission control", "counter", "admission_rejected_connections" },
        .{ "wizdns_listener_runtime_rejected_ingress_queue_total", "Ingress items rejected by listener admission control", "counter", "admission_rejected_ingress_queue" },
        .{ "wizdns_listener_runtime_rejected_result_queue_total", "Results rejected by listener admission control", "counter", "admission_rejected_result_queue" },
        .{ "wizdns_listener_runtime_ingress_queue_depth", "Listener ingress queue depth", "gauge", "ingress_queue_depth" },
        .{ "wizdns_listener_runtime_ingress_queue_peak", "Listener ingress queue peak depth", "gauge", "ingress_queue_peak" },
        .{ "wizdns_listener_runtime_ingress_queue_dropped_total", "Dropped listener ingress queue items", "counter", "ingress_queue_dropped" },
        .{ "wizdns_listener_runtime_ingress_queue_max_len", "Listener ingress queue max capacity", "gauge", "ingress_queue_max_len" },
        .{ "wizdns_listener_runtime_ingress_queue_oldest_age_ms", "Age of oldest item in listener ingress queue in milliseconds", "gauge", "ingress_queue_oldest_age_ms" },
        .{ "wizdns_listener_runtime_result_queue_depth", "Listener result queue depth", "gauge", "result_queue_depth" },
        .{ "wizdns_listener_runtime_result_queue_peak", "Listener result queue peak depth", "gauge", "result_queue_peak" },
        .{ "wizdns_listener_runtime_result_queue_dropped_total", "Dropped listener result queue items", "counter", "result_queue_dropped" },
        .{ "wizdns_listener_runtime_result_queue_max_len", "Listener result queue max capacity", "gauge", "result_queue_max_len" },
        .{ "wizdns_listener_runtime_result_queue_oldest_age_ms", "Age of oldest item in listener result queue in milliseconds", "gauge", "result_queue_oldest_age_ms" },
        .{ "wizdns_listener_runtime_packet_buffer_allocated", "Allocated listener packet buffers", "gauge", "packet_buffer_allocated" },
        .{ "wizdns_listener_runtime_packet_buffer_bytes", "Allocated listener packet buffer bytes", "gauge", "packet_buffer_bytes" },
        .{ "wizdns_listener_runtime_h2_stream_capacity", "Shared listener H2 stream storage slots", "gauge", "h2_stream_capacity" },
        .{ "wizdns_listener_runtime_h2_stream_used", "Listener H2 stream slots retained by receiving, querying or sending streams", "gauge", "h2_stream_used" },
        .{ "wizdns_listener_runtime_h2_stream_rejected_total", "Listener H2 streams rejected by shared storage exhaustion", "counter", "h2_stream_rejected" },
        .{ "wizdns_listener_runtime_quic_native_capacity_bytes", "Shared QUIC native allocation byte limit", "gauge", "quic_native_capacity_bytes" },
        .{ "wizdns_listener_runtime_quic_native_used_bytes", "Shared QUIC native allocated bytes including quota headers", "gauge", "quic_native_used_bytes" },
        .{ "wizdns_listener_runtime_quic_native_rejected_total", "Shared QUIC native allocation attempts rejected by byte limit", "counter", "quic_native_rejected" },
        .{ "wizdns_listener_runtime_quic_stream_capacity", "Shared listener QUIC stream storage slots", "gauge", "quic_stream_capacity" },
        .{ "wizdns_listener_runtime_quic_stream_used", "Listener QUIC stream slots retained through receive, query and protocol borrowing", "gauge", "quic_stream_used" },
        .{ "wizdns_listener_runtime_quic_stream_rejected_total", "Listener QUIC streams rejected by shared storage exhaustion", "counter", "quic_stream_rejected" },
        .{ "wizdns_listener_runtime_quic_id_range_capacity", "Shared listener QUIC sparse stream ID ranges", "gauge", "quic_id_range_capacity" },
        .{ "wizdns_listener_runtime_quic_id_range_used", "Listener QUIC ID ranges retained until gaps close or connections end", "gauge", "quic_id_range_used" },
        .{ "wizdns_listener_runtime_quic_id_range_rejected_total", "Listener QUIC streams rejected by sparse ID storage exhaustion", "counter", "quic_id_range_rejected" },
    }) |spec| {
        try writePromHeader(writer, spec[0], spec[1], spec[2]);
        for (listeners) |listener| {
            const runtime = listener.runtime orelse continue;
            const labels = listenerBaseLabels(listener);
            try writePromMetric(writer, spec[0], &labels, "{d}", .{@field(runtime, spec[3])});
        }
    }

    try writeListenerWaitMetrics(writer, listeners);
}

fn writeListenerWaitMetrics(writer: anytype, listeners: []const metrics.ListenerSnapshot) !void {
    const prefix = "wizdns_listener_runtime_";
    inline for (.{ "calls", "ready_entries", "empty_returns", "errors", "fd_samples" }) |field| {
        try writePromHeader(writer, prefix ++ "wait_" ++ field ++ "_total", "Listener runtime wait " ++ field, "counter");
        for (listeners) |listener| {
            const runtime = listener.runtime orelse continue;
            const labels = listenerBaseLabels(listener);
            try writePromMetric(writer, prefix ++ "wait_" ++ field ++ "_total", &labels, "{d}", .{@field(runtime.wait, field)});
        }
    }
    inline for (.{ "fd_peak", "watches", "ready_objects", "retiring_watches" }) |field| {
        try writePromHeader(writer, prefix ++ "wait_" ++ field, "Listener runtime wait " ++ field, "gauge");
        for (listeners) |listener| {
            const runtime = listener.runtime orelse continue;
            const labels = listenerBaseLabels(listener);
            try writePromMetric(writer, prefix ++ "wait_" ++ field, &labels, "{d}", .{@field(runtime.wait, field)});
        }
    }
    inline for (.{
        .{ "wait_backend_calls_total", "Listener runtime wait calls by backend", "counter", "backend_calls" },
        .{ "event_backend_instances", "Listener runtime event backend instances", "gauge", "backend_instances" },
        .{ "event_backend_fallback_instances", "Listener runtime fallback backend instances", "gauge", "fallback_instances" },
        .{ "event_backend_migrating_instances", "Listener runtime migrating backend instances", "gauge", "migrating_instances" },
    }) |spec| {
        try writePromHeader(writer, prefix ++ spec[0], spec[1], spec[2]);
        for (listeners) |listener| {
            const runtime = listener.runtime orelse continue;
            inline for (std.meta.tags(wait_metrics.Backend), 0..) |backend, i| {
                const labels = [_]PromLabel{
                    .{ .name = "listener", .value = listener.name },
                    .{ .name = "protocol", .value = listener.protocol },
                    .{ .name = "backend", .value = @tagName(backend) },
                };
                try writePromMetric(writer, prefix ++ spec[0], &labels, "{d}", .{@field(runtime.wait, spec[3])[i]});
            }
        }
    }
    try writePromHeader(writer, prefix ++ "event_backend_fallback_reason_instances", "Listener runtime backend fallback instances by reason", "gauge");
    for (listeners) |listener| {
        const runtime = listener.runtime orelse continue;
        inline for (std.meta.tags(wait_metrics.Fallback), 0..) |reason, i| {
            const labels = [_]PromLabel{
                .{ .name = "listener", .value = listener.name },
                .{ .name = "protocol", .value = listener.protocol },
                .{ .name = "reason", .value = @tagName(reason) },
            };
            try writePromMetric(writer, prefix ++ "event_backend_fallback_reason_instances", &labels, "{d}", .{runtime.wait.fallback_reasons[i]});
        }
    }
}

fn writeUpstreamMetrics(writer: anytype, upstreams: []const metrics.UpstreamSnapshot) !void {
    if (upstreams.len == 0) return;

    try writePromHeader(writer, "wizdns_upstream_requests_total", "Total upstream requests", "counter");
    for (upstreams) |upstream| {
        try writePromMetric(writer, "wizdns_upstream_requests_total", &.{
            .{ .name = "upstream", .value = upstream.name },
            .{ .name = "protocol", .value = upstream.protocol },
        }, "{d}", .{upstream.requests_total});
    }

    try writePromHeader(writer, "wizdns_upstream_responses_total", "Upstream responses by rcode", "counter");
    for (upstreams) |upstream| {
        for (upstream.responses_by_rcode, 0..) |count, idx| {
            try writePromMetric(writer, "wizdns_upstream_responses_total", &.{
                .{ .name = "upstream", .value = upstream.name },
                .{ .name = "rcode", .value = @as(metrics.RcodeBucket, @fromBackingInt(@intCast(idx))).asString() },
            }, "{d}", .{count});
        }
    }

    try writePromHeader(writer, "wizdns_upstream_request_duration_seconds", "Upstream request duration", "histogram");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writeDurationHistogram(writer, "wizdns_upstream_request_duration_seconds", upstream.request_duration, &label);
    }

    try writePromHeader(writer, "wizdns_upstream_lane_queue_wait_seconds", "Upstream lane queue wait duration", "histogram");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writeDurationHistogram(writer, "wizdns_upstream_lane_queue_wait_seconds", upstream.lane_queue_wait, &label);
    }

    try writePromHeader(writer, "wizdns_upstream_lane_completion_latency_seconds", "Upstream lane completion latency", "histogram");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writeDurationHistogram(writer, "wizdns_upstream_lane_completion_latency_seconds", upstream.lane_completion_latency, &label);
    }

    try writePromHeader(writer, "wizdns_upstream_latency_ewma_seconds", "Upstream EWMA latency in seconds", "gauge");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_latency_ewma_seconds", &label, "{d:.6}", .{upstream.latency_ewma_ms / 1000.0});
    }

    inline for (.{
        .{ "wizdns_upstream_inflight", "Current inflight upstream queries", "gauge", "inflight" },
        .{ "wizdns_upstream_quic_native_capacity_bytes", "Shared QUIC native allocation byte limit", "gauge", "quic_native_capacity_bytes" },
        .{ "wizdns_upstream_quic_native_used_bytes", "Shared QUIC native allocated bytes including quota headers", "gauge", "quic_native_used_bytes" },
        .{ "wizdns_upstream_quic_native_rejected_total", "Shared QUIC native allocation attempts rejected by byte limit", "counter", "quic_native_rejected" },
        .{ "wizdns_upstream_target_concurrency", "Target concurrency for upstream", "gauge", "target_concurrency" },
        .{ "wizdns_upstream_budget_rejected_total", "Queries rejected by upstream budget", "counter", "budget_rejected_total" },
        .{ "wizdns_upstream_transport_connection_budget_target", "Upstream transport connection budget target", "gauge", "transport_connection_budget_target" },
        .{ "wizdns_upstream_transport_peer_capacity_known_lanes", "Lanes with known peer stream capacity", "gauge", "transport_peer_capacity_known_lanes" },
        .{ "wizdns_upstream_transport_peer_capacity_ready_lanes", "Lanes ready with peer stream capacity", "gauge", "transport_peer_capacity_ready_lanes" },
        .{ "wizdns_upstream_transport_peer_stream_capacity_total", "Total peer stream capacity across lanes", "gauge", "transport_peer_stream_capacity_total" },
        .{ "wizdns_upstream_failures_total", "Total upstream failures", "counter", "failures_total" },
        .{ "wizdns_upstream_success_total", "Total upstream successes", "counter", "success_total" },
        .{ "wizdns_upstream_canceled_total", "Total canceled upstream queries", "counter", "canceled_total" },
        .{ "wizdns_upstream_penalty_ms", "Current upstream adaptive penalty in milliseconds", "gauge", "penalty_ms" },
    }) |spec| {
        try writePromHeader(writer, spec[0], spec[1], spec[2]);
        for (upstreams) |upstream| {
            const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
            try writePromMetric(writer, spec[0], &label, "{d}", .{@field(upstream, spec[3])});
        }
    }

    try writePromHeader(writer, "wizdns_upstream_circuit_state", "Upstream circuit breaker state (0=closed, 1=half_open, 2=open)", "gauge");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_circuit_state", &label, "{d}", .{upstream.circuit_state.asGauge()});
    }

    try writePromHeader(writer, "wizdns_upstream_circuit_open_total", "Times upstream circuit breaker opened", "counter");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_circuit_open_total", &label, "{d}", .{upstream.circuit_open_total});
    }

    try writePromHeader(writer, "wizdns_upstream_timeout_total", "Total upstream timeouts", "counter");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_timeout_total", &label, "{d}", .{upstream.timeout_total});
    }

    try writePromHeader(writer, "wizdns_upstream_timeout_ratio", "Recent upstream timeout ratio", "gauge");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_timeout_ratio", &label, "{d:.4}", .{@as(f64, @floatFromInt(upstream.timeout_ratio_x10000)) / 10000.0});
    }

    try writePromHeader(writer, "wizdns_upstream_error_ratio", "Recent upstream error ratio", "gauge");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_error_ratio", &label, "{d:.4}", .{@as(f64, @floatFromInt(upstream.error_ratio_x10000)) / 10000.0});
    }

    try writePromHeader(writer, "wizdns_upstream_transport_errors_total", "Upstream transport errors by reason", "counter");
    for (upstreams) |upstream| {
        inline for (.{
            .{ "fd_quota_exceeded", "fd_quota_exceeded_total" },
            .{ "system_fd_quota_exceeded", "system_fd_quota_exceeded_total" },
            .{ "socket_buffer_exhausted", "socket_buffer_exhausted_total" },
            .{ "allocator_out_of_memory", "allocator_out_of_memory_total" },
            .{ "upstream_overload", "upstream_overload_total" },
            .{ "other_error", "other_error_total" },
        }) |field| {
            try writePromMetric(writer, "wizdns_upstream_transport_errors_total", &.{
                .{ .name = "upstream", .value = upstream.name },
                .{ .name = "reason", .value = field[0] },
            }, "{d}", .{@field(upstream, field[1])});
        }
    }

    try writePromHeader(writer, "wizdns_upstream_connection_reuse_total", "Total upstream connection reuses", "counter");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_connection_reuse_total", &label, "{d}", .{upstream.connection_reuse_total});
    }

    try writePromHeader(writer, "wizdns_upstream_runtime_state", "Upstream runtime state (0=cold, 1=warm, 2=draining)", "gauge");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_runtime_state", &label, "{d}", .{upstream.runtime_state.asGauge()});
    }

    inline for (.{
        .{ "wizdns_upstream_runtime_generation", "Upstream runtime generation", "gauge", "runtime_generation" },
        .{ "wizdns_upstream_runtime_driver_count", "Upstream runtime driver count", "gauge", "runtime_driver_count" },
        .{ "wizdns_upstream_runtime_lane_count", "Upstream runtime lane count", "gauge", "runtime_lane_count" },
        .{ "wizdns_upstream_runtime_inflight", "Upstream runtime inflight queries", "gauge", "inflight" },
    }) |spec| {
        try writePromHeader(writer, spec[0], spec[1], spec[2]);
        for (upstreams) |upstream| {
            const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
            try writePromMetric(writer, spec[0], &label, "{d}", .{@field(upstream, spec[3])});
        }
    }

    try writePromHeader(writer, "wizdns_upstream_runtime_last_used_seconds", "Monotonic timestamp when upstream runtime was last used", "gauge");
    for (upstreams) |upstream| {
        const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
        try writePromMetric(writer, "wizdns_upstream_runtime_last_used_seconds", &label, "{d:.6}", .{@as(f64, @floatFromInt(upstream.runtime_last_used_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s))});
    }

    try writeUpstreamWaitMetrics(writer, upstreams);

    inline for (.{
        .{ "wizdns_upstream_runtime_warm_total", "Total upstream runtime warm initializations", "counter", "runtime_warm_total" },
        .{ "wizdns_upstream_runtime_create_fail_total", "Total upstream runtime creation failures", "counter", "runtime_create_fail_total" },
        .{ "wizdns_upstream_runtime_pressure_count", "Upstream runtime pressure observations", "gauge", "runtime_pressure_count" },
    }) |spec| {
        try writePromHeader(writer, spec[0], spec[1], spec[2]);
        for (upstreams) |upstream| {
            const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
            try writePromMetric(writer, spec[0], &label, "{d}", .{@field(upstream, spec[3])});
        }
    }
}

fn writeUpstreamWaitMetrics(writer: anytype, upstreams: []const metrics.UpstreamSnapshot) !void {
    const prefix = "wizdns_upstream_runtime_";
    inline for (.{ "calls", "ready_entries", "empty_returns", "errors", "fd_samples" }) |field| {
        try writePromHeader(writer, prefix ++ "wait_" ++ field ++ "_total", "Upstream runtime wait " ++ field, "counter");
        for (upstreams) |upstream| {
            const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
            try writePromMetric(writer, prefix ++ "wait_" ++ field ++ "_total", &label, "{d}", .{@field(upstream.runtime_wait, field)});
        }
    }
    inline for (.{ "fd_peak", "watches", "ready_objects", "retiring_watches" }) |field| {
        try writePromHeader(writer, prefix ++ "wait_" ++ field, "Upstream runtime wait " ++ field, "gauge");
        for (upstreams) |upstream| {
            const label = [_]PromLabel{.{ .name = "upstream", .value = upstream.name }};
            try writePromMetric(writer, prefix ++ "wait_" ++ field, &label, "{d}", .{@field(upstream.runtime_wait, field)});
        }
    }
    inline for (.{
        .{ "wait_backend_calls_total", "Upstream runtime wait calls by backend", "counter", "backend_calls" },
        .{ "event_backend_instances", "Upstream runtime event backend instances", "gauge", "backend_instances" },
        .{ "event_backend_fallback_instances", "Upstream runtime fallback backend instances", "gauge", "fallback_instances" },
        .{ "event_backend_migrating_instances", "Upstream runtime migrating backend instances", "gauge", "migrating_instances" },
    }) |spec| {
        try writePromHeader(writer, prefix ++ spec[0], spec[1], spec[2]);
        for (upstreams) |upstream| {
            inline for (std.meta.tags(wait_metrics.Backend), 0..) |backend, i| {
                const labels = [_]PromLabel{
                    .{ .name = "upstream", .value = upstream.name },
                    .{ .name = "backend", .value = @tagName(backend) },
                };
                try writePromMetric(writer, prefix ++ spec[0], &labels, "{d}", .{@field(upstream.runtime_wait, spec[3])[i]});
            }
        }
    }
    try writePromHeader(writer, prefix ++ "event_backend_fallback_reason_instances", "Upstream runtime backend fallback instances by reason", "gauge");
    for (upstreams) |upstream| {
        inline for (std.meta.tags(wait_metrics.Fallback), 0..) |reason, i| {
            const labels = [_]PromLabel{
                .{ .name = "upstream", .value = upstream.name },
                .{ .name = "reason", .value = @tagName(reason) },
            };
            try writePromMetric(writer, prefix ++ "event_backend_fallback_reason_instances", &labels, "{d}", .{upstream.runtime_wait.fallback_reasons[i]});
        }
    }
}

fn writeRuleAndActionMetrics(writer: anytype, rules: anytype, actions: anytype) !void {
    try writePromHeader(writer, "wizdns_rules_evaluations_total", "Rule evaluations by phase", "counter");
    try writer.print("wizdns_rules_evaluations_total{{phase=\"request\"}} {d}\n", .{rules.evaluations_request});
    try writer.print("wizdns_rules_evaluations_total{{phase=\"response\"}} {d}\n", .{rules.evaluations_response});

    try writePromHeader(writer, "wizdns_rules_matched_total", "Matched rule evaluations by phase", "counter");
    try writer.print("wizdns_rules_matched_total{{phase=\"request\"}} {d}\n", .{rules.matched_request});
    try writer.print("wizdns_rules_matched_total{{phase=\"response\"}} {d}\n", .{rules.matched_response});

    try writePromHeader(writer, "wizdns_rules_no_match_total", "Unmatched rule evaluations by phase", "counter");
    try writer.print("wizdns_rules_no_match_total{{phase=\"request\"}} {d}\n", .{rules.no_match_request});
    try writer.print("wizdns_rules_no_match_total{{phase=\"response\"}} {d}\n", .{rules.no_match_response});

    if (rules.hits.len != 0) {
        try writePromHeader(writer, "wizdns_rules_hit_total", "Hits per configured rule", "counter");
        for (rules.hits) |rule_hit| {
            try writer.writeAll("wizdns_rules_hit_total{rule_name=\"");
            try writePromLabelString(writer, rule_hit.name);
            try writer.print("\",rule_index=\"{d}\"}} {d}\n", .{ rule_hit.index, rule_hit.hits });
        }
    }

    if (actions.forward_by_upstream.len != 0) {
        try writePromHeader(writer, "wizdns_action_forward_total", "Forward action count", "counter");
        for (actions.forward_by_upstream) |forward| {
            try writePromMetric(writer, "wizdns_action_forward_total", &.{.{ .name = "upstream", .value = forward.name }}, "{d}", .{forward.total});
        }
    }

    try writePromHeader(writer, "wizdns_action_reject_total", "Reject action count", "counter");
    for (actions.reject_by_rcode, 0..) |count, idx| {
        try writer.print("wizdns_action_reject_total{{rcode=\"{s}\"}} {d}\n", .{ @as(metrics.RcodeBucket, @fromBackingInt(@intCast(idx))).asString(), count });
    }

    try writePromHeader(writer, "wizdns_action_drop_total", "Drop action count", "counter");
    try writer.print("wizdns_action_drop_total {d}\n", .{actions.drop});
    try writePromHeader(writer, "wizdns_action_reply_total", "Reply action count", "counter");
    try writer.print("wizdns_action_reply_total {d}\n", .{actions.reply});
    try writePromHeader(writer, "wizdns_action_modify_total", "Modify action count", "counter");
    try writer.print("wizdns_action_modify_total {d}\n", .{actions.modify});
    try writePromHeader(writer, "wizdns_action_continue_total", "Continue action count", "counter");
    try writer.print("wizdns_action_continue_total {d}\n", .{actions.continue_count});
}

fn writeCacheMetrics(writer: anytype, comptime prefix: []const u8, cache: anytype) !void {
    try writePromHeader(writer, prefix ++ "hits_total", "Cache hits", "counter");
    try writer.print(prefix ++ "hits_total {d}\n", .{cache.hits});
    try writePromHeader(writer, prefix ++ "misses_total", "Cache misses", "counter");
    try writer.print(prefix ++ "misses_total {d}\n", .{cache.misses});
    try writePromHeader(writer, prefix ++ "policy_invalid_misses_total", "Cache misses due to policy epoch invalidation", "counter");
    try writer.print(prefix ++ "policy_invalid_misses_total {d}\n", .{cache.policy_invalid_misses});
    try writePromHeader(writer, prefix ++ "expired_misses_total", "Cache misses due to TTL expiration", "counter");
    try writer.print(prefix ++ "expired_misses_total {d}\n", .{cache.expired_misses});
    try writePromHeader(writer, prefix ++ "stale_hits_total", "Cache stale hits", "counter");
    try writer.print(prefix ++ "stale_hits_total {d}\n", .{cache.stale_hits});
    try writePromHeader(writer, prefix ++ "prefetch_hits_total", "Cache prefetch triggers", "counter");
    try writer.print(prefix ++ "prefetch_hits_total {d}\n", .{cache.prefetch_hits});
    try writePromHeader(writer, prefix ++ "uncacheable_total", "Uncacheable responses observed", "counter");
    try writer.print(prefix ++ "uncacheable_total {d}\n", .{cache.uncacheable});
    try writePromHeader(writer, prefix ++ "evictions_total", "Cache entry evictions", "counter");
    try writer.print(prefix ++ "evictions_total {d}\n", .{cache.evictions});
    try writePromHeader(writer, prefix ++ "entries", "Current cache entries", "gauge");
    try writer.print(prefix ++ "entries {d}\n", .{cache.entries});
    try writePromHeader(writer, prefix ++ "bytes", "Current cache memory usage in bytes", "gauge");
    try writer.print(prefix ++ "bytes {d}\n", .{cache.total_bytes});
    try writePromHeader(writer, prefix ++ "hit_rate", "Cache hit rate ratio", "gauge");
    try writer.print(prefix ++ "hit_rate {d:.6}\n", .{cache.hitRate()});
}

fn writeUpstreamGroupMetrics(writer: anytype, groups: []const metrics.UpstreamGroupSnapshot) !void {
    if (groups.len == 0) return;

    try writePromHeader(writer, "wizdns_upstream_group_requests_total", "Total requests dispatched to upstream group", "counter");
    for (groups) |group| {
        try writePromMetric(writer, "wizdns_upstream_group_requests_total", &.{
            .{ .name = "group", .value = group.name },
            .{ .name = "strategy", .value = group.strategy },
        }, "{d}", .{group.requests_total});
    }

    var any_race = false;
    for (groups) |group| {
        if (std.mem.eql(u8, group.strategy, "race")) {
            any_race = true;
            break;
        }
    }
    if (any_race) {
        inline for (.{
            .{ "wizdns_upstream_group_race_submitted_total", "Race group total submitted member requests", "counter", "race_submitted_total" },
            .{ "wizdns_upstream_group_race_canceled_total", "Race group total canceled losing requests", "counter", "race_canceled_total" },
            .{ "wizdns_upstream_group_race_winner_total", "Race group total winning completions", "counter", "race_winner_total" },
            .{ "wizdns_upstream_group_race_winner_index_sum", "Race group cumulative winning member index", "counter", "race_winner_index_sum" },
            .{ "wizdns_upstream_group_race_member_count_sum", "Race group cumulative raced member count", "counter", "race_member_count_sum" },
            .{ "wizdns_upstream_group_race_last_parallelism", "Race group parallelism of the last query", "gauge", "race_last_parallelism" },
        }) |spec| {
            try writePromHeader(writer, spec[0], spec[1], spec[2]);
            for (groups) |group| {
                if (!std.mem.eql(u8, group.strategy, "race")) continue;
                try writePromMetric(writer, spec[0], &.{.{ .name = "group", .value = group.name }}, "{d}", .{@field(group, spec[3])});
            }
        }
    }

    var any_members = false;
    for (groups) |group| {
        if (group.members.len != 0) {
            any_members = true;
            break;
        }
    }
    if (any_members) {
        try writePromHeader(writer, "wizdns_upstream_group_member_selected_total", "Total times an upstream group member was selected", "counter");
        for (groups) |group| {
            for (group.members) |member| {
                try writePromMetric(writer, "wizdns_upstream_group_member_selected_total", &.{
                    .{ .name = "group", .value = group.name },
                    .{ .name = "member", .value = member.name },
                }, "{d}", .{member.selected_total});
            }
        }
    }
}

fn writeResourceMetrics(writer: anytype, resources: []const metrics.ResourceSnapshot) !void {
    if (resources.len == 0) return;

    try writePromHeader(writer, "wizdns_resource_update_total", "Resource update attempts by status", "counter");
    for (resources) |resource| {
        try writePromMetric(writer, "wizdns_resource_update_total", &.{
            .{ .name = "resource_name", .value = resource.name },
            .{ .name = "status", .value = "ok" },
        }, "{d}", .{resource.updates_ok});
        try writePromMetric(writer, "wizdns_resource_update_total", &.{
            .{ .name = "resource_name", .value = resource.name },
            .{ .name = "status", .value = "error" },
        }, "{d}", .{resource.updates_error});
    }

    try writePromHeader(writer, "wizdns_resource_entries", "Entries in active resource snapshot", "gauge");
    for (resources) |resource| {
        try writePromMetric(writer, "wizdns_resource_entries", &.{
            .{ .name = "resource_name", .value = resource.name },
            .{ .name = "type", .value = resource.resource_type },
            .{ .name = "format", .value = resource.format },
        }, "{d}", .{resource.entries});
    }

    try writePromHeader(writer, "wizdns_resource_snapshot_bytes", "Active resource snapshot memory in bytes", "gauge");
    for (resources) |resource| {
        try writePromMetric(writer, "wizdns_resource_snapshot_bytes", &.{
            .{ .name = "resource_name", .value = resource.name },
            .{ .name = "type", .value = resource.resource_type },
            .{ .name = "format", .value = resource.format },
        }, "{d}", .{resource.snapshot_bytes});
    }

    try writePromHeader(writer, "wizdns_resource_snapshot_component_bytes", "Active resource snapshot memory breakdown by component", "gauge");
    for (resources) |resource| {
        inline for (.{
            .{ "container", "snapshot_container_bytes" },
            .{ "matcher_core", "snapshot_matcher_core_bytes" },
            .{ "matcher_index", "snapshot_matcher_index_bytes" },
            .{ "string", "snapshot_string_bytes" },
            .{ "regex", "snapshot_regex_bytes" },
            .{ "addr", "snapshot_addr_bytes" },
            .{ "rule", "snapshot_rule_bytes" },
            .{ "lookup_index", "snapshot_lookup_index_bytes" },
        }) |comp| {
            try writePromMetric(writer, "wizdns_resource_snapshot_component_bytes", &.{
                .{ .name = "resource_name", .value = resource.name },
                .{ .name = "type", .value = resource.resource_type },
                .{ .name = "format", .value = resource.format },
                .{ .name = "component", .value = comp[0] },
            }, "{d}", .{@field(resource, comp[1])});
        }
    }

    try writePromHeader(writer, "wizdns_resource_build_peak_bytes", "Peak memory during last resource build", "gauge");
    for (resources) |resource| {
        try writePromMetric(writer, "wizdns_resource_build_peak_bytes", &.{.{ .name = "resource_name", .value = resource.name }}, "{d}", .{resource.build_peak_bytes});
    }

    try writePromHeader(writer, "wizdns_resource_reload_overlap_bytes", "Memory held simultaneously by old and new snapshots during reload", "gauge");
    for (resources) |resource| {
        try writePromMetric(writer, "wizdns_resource_reload_overlap_bytes", &.{.{ .name = "resource_name", .value = resource.name }}, "{d}", .{resource.reload_overlap_bytes});
    }

    try writePromHeader(writer, "wizdns_resource_last_update_timestamp", "Unix timestamp of last successful resource update", "gauge");
    for (resources) |resource| {
        try writePromMetric(writer, "wizdns_resource_last_update_timestamp", &.{.{ .name = "resource_name", .value = resource.name }}, "{d}", .{resource.last_update_timestamp});
    }
}

fn writeRefreshMetrics(writer: anytype, refresh: anytype) !void {
    try writePromHeader(writer, "wizdns_refresh_queue_depth", "Current background cache refresh queue depth", "gauge");
    try writer.print("wizdns_refresh_queue_depth {d}\n", .{refresh.queue_depth});
    try writePromHeader(writer, "wizdns_refresh_active", "Current active background cache refresh queries", "gauge");
    try writer.print("wizdns_refresh_active {d}\n", .{refresh.active});
    try writePromHeader(writer, "wizdns_refresh_queue_total", "Total queued background cache refresh tasks", "counter");
    try writer.print("wizdns_refresh_queue_total {d}\n", .{refresh.queue_total});
    try writePromHeader(writer, "wizdns_refresh_processed_total", "Total processed background cache refresh tasks", "counter");
    try writer.print("wizdns_refresh_processed_total {d}\n", .{refresh.processed_total});
    try writePromHeader(writer, "wizdns_refresh_rejected_total", "Total rejected background cache refresh tasks", "counter");
    try writer.print("wizdns_refresh_rejected_total {d}\n", .{refresh.rejected_total});
    try writePromHeader(writer, "wizdns_refresh_coalesced_total", "Total coalesced duplicate background cache refresh tasks", "counter");
    try writer.print("wizdns_refresh_coalesced_total {d}\n", .{refresh.coalesced_total});
}

fn writeSingleWaitMetrics(writer: anytype, comptime prefix: []const u8, snapshot: wait_metrics.Snapshot, base_labels: anytype) !void {
    inline for (.{ "calls", "ready_entries", "empty_returns", "errors", "fd_samples" }) |field| {
        try writePromHeader(writer, prefix ++ "wait_" ++ field ++ "_total", "Runtime wait " ++ field, "counter");
        try writePromMetric(writer, prefix ++ "wait_" ++ field ++ "_total", &base_labels, "{d}", .{@field(snapshot, field)});
    }
    inline for (.{ "fd_peak", "watches", "ready_objects", "retiring_watches" }) |field| {
        try writePromHeader(writer, prefix ++ "wait_" ++ field, "Runtime wait " ++ field, "gauge");
        try writePromMetric(writer, prefix ++ "wait_" ++ field, &base_labels, "{d}", .{@field(snapshot, field)});
    }
    inline for (.{
        .{ "wait_backend_calls_total", "Runtime wait calls by backend", "counter", "backend_calls" },
        .{ "event_backend_instances", "Runtime event backend instances", "gauge", "backend_instances" },
        .{ "event_backend_fallback_instances", "Runtime fallback backend instances", "gauge", "fallback_instances" },
        .{ "event_backend_migrating_instances", "Runtime migrating backend instances", "gauge", "migrating_instances" },
    }) |spec| {
        try writePromHeader(writer, prefix ++ spec[0], spec[1], spec[2]);
        inline for (std.meta.tags(wait_metrics.Backend), 0..) |backend, i| {
            const labels = base_labels ++ [_]PromLabel{.{ .name = "backend", .value = @tagName(backend) }};
            try writePromMetric(writer, prefix ++ spec[0], &labels, "{d}", .{@field(snapshot, spec[3])[i]});
        }
    }
    try writePromHeader(writer, prefix ++ "event_backend_fallback_reason_instances", "Runtime backend fallback instances by reason", "gauge");
    inline for (std.meta.tags(wait_metrics.Fallback), 0..) |reason, i| {
        const labels = base_labels ++ [_]PromLabel{.{ .name = "reason", .value = @tagName(reason) }};
        try writePromMetric(writer, prefix ++ "event_backend_fallback_reason_instances", &labels, "{d}", .{snapshot.fallback_reasons[i]});
    }
}
