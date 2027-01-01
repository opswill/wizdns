// Prometheus and JSON metrics formatting contract tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const metrics = @import("wizdns").observability.metrics;
const metrics_format = ti.observability.metrics_format;
const metrics_format_json = ti.observability.metrics_format_json;

const FailingWriter = struct {
    remaining: usize,
    pub fn writeAll(self: *FailingWriter, _: []const u8) !void {
        if (self.remaining == 0) return error.OutputFailed;
        self.remaining -= 1;
    }
    pub fn print(self: *FailingWriter, comptime _: []const u8, _: anytype) !void {
        try self.writeAll("");
    }
};

fn expectOutputFailurePropagation(snapshot: metrics.MetricsSnapshot) !void {
    inline for (.{ metrics_format.formatPrometheus, metrics_format_json.formatJson }) |format| {
        var counter = FailingWriter{ .remaining = std.math.maxInt(usize) };
        try format(snapshot, &counter);
        const calls = std.math.maxInt(usize) - counter.remaining;
        for ([_]usize{ 0, calls / 2, calls - 1 }) |fail_at| {
            var writer = FailingWriter{ .remaining = fail_at };
            try std.testing.expectError(error.OutputFailed, format(snapshot, &writer));
        }
    }
}

test "global.metrics_format: duration buckets preserve nanosecond boundaries and seconds labels" {
    const listeners = [_]@import("wizdns").config.types.Listener{.{
        .name = "udp-main",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 53,
        .tls = null,
    }};
    const collector = try metrics.MetricsCollector.init(std.testing.io, std.testing.allocator, &listeners, &.{}, &.{});
    defer collector.deinit();
    collector.observeRequestDuration("udp-main", std.time.ns_per_ms);
    collector.observeRequestDuration("udp-main", std.time.ns_per_ms + 1);
    collector.observeRequestDuration("udp-main", 10 * std.time.ns_per_s + 1);
    var snapshot = try collector.snapshot(std.testing.allocator);
    defer snapshot.deinit(std.testing.allocator);
    for ([_]metrics.DurationHistogramSnapshot{ snapshot.dns.request_duration, snapshot.listeners[0].request_duration }) |histogram| {
        try std.testing.expectEqual(@as(u64, 1), histogram.counts[0]);
        try std.testing.expectEqual(@as(u64, 1), histogram.counts[1]);
        try std.testing.expectEqual(@as(u64, 1), histogram.counts[histogram.counts.len - 1]);
        try std.testing.expectEqual(@as(u64, 3), histogram.count);
        try std.testing.expectEqual(@as(u64, 10 * std.time.ns_per_s + 2 * std.time.ns_per_ms + 2), histogram.sum_ns);
    }
    var output = BufferWriter.init(std.testing.allocator);
    defer output.deinit();
    try metrics_format.formatPrometheus(snapshot, &output);
    try std.testing.expect(std.mem.find(u8, output.list.items, "wizdns_dns_request_duration_seconds_bucket{le=\"0.001\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, output.list.items, "wizdns_dns_request_duration_seconds_bucket{le=\"10.000\"} 2\n") != null);
    try std.testing.expect(std.mem.find(u8, output.list.items, "wizdns_dns_request_duration_seconds_bucket{le=\"+Inf\"} 3\n") != null);
}

fn makeTopDomains(allocator: std.mem.Allocator) ![]metrics.TopDomainEntry {
    const domains = try allocator.alloc(metrics.TopDomainEntry, 2);
    errdefer allocator.free(domains);

    domains[0] = .{
        .rank = 1,
        .domain = try allocator.dupe(u8, "www.google.com"),
        .queries = 42,
    };
    errdefer allocator.free(domains[0].domain);

    domains[1] = .{
        .rank = 2,
        .domain = try allocator.dupe(u8, "api.github.com"),
        .queries = 21,
    };
    return domains;
}

const BufferWriter = struct {
    allocator: std.mem.Allocator,
    list: std.ArrayList(u8),

    pub fn init(allocator: std.mem.Allocator) BufferWriter {
        return .{
            .allocator = allocator,
            .list = std.ArrayList(u8).empty,
        };
    }

    pub fn deinit(self: *BufferWriter) void {
        self.list.deinit(self.allocator);
    }

    pub fn writeAll(self: *BufferWriter, bytes: []const u8) !void {
        try self.list.appendSlice(self.allocator, bytes);
    }

    pub fn print(self: *BufferWriter, comptime fmt: []const u8, args: anytype) !void {
        var buf: [4096]u8 = undefined;
        const line = try std.mem.print(&buf, fmt, args);
        try self.writeAll(line);
    }
};

test "global.metrics_format: formatters include upstream metrics" {
    const allocator = std.testing.allocator;

    var snapshot = metrics.MetricsSnapshot{
        .server = .{
            .version = "0.1.0",
            .os = "linux",
            .arch = "x86_64",
            .zig_version_major = 0,
            .zig_version_minor = 16,
            .zig_version_patch = 0,
            .uptime_seconds = 10,
        },
        .process = .{
            .available = true,
            .resident_memory_bytes = 64 * 1024 * 1024,
            .peak_resident_memory_bytes = 128 * 1024 * 1024,
            .virtual_memory_bytes = 256 * 1024 * 1024,
            .open_fd_count = 48,
            .fd_soft_limit = 1024,
            .fd_hard_limit = 4096,
            .fd_pressure_x10000 = 468,
            .thread_count = 97,
            .socket_process_fd_quota_exceeded_total = 2,
            .socket_system_fd_quota_exceeded_total = 1,
            .socket_resource_exhausted_total = 3,
            .cpu_user_seconds_total = 1.5,
            .cpu_system_seconds_total = 0.5,
            .cpu_usage_percent_30s = 12.5,
            .logical_cpu_count = 8,
        },
        .logger = .{
            .enabled = true,
            .queue_capacity = 128,
            .queue_depth = 3,
            .queue_high_water = 9,
            .queue_slot_bytes = 2048,
            .queue_bytes = 262_144,
            .dropped_debug_total = 4,
            .dropped_info_total = 2,
            .dropped_warn_total = 1,
            .dropped_error_total = 3,
            .slow_sink_total = 1,
            .sink_write_error_total = 3,
        },
        .dns = .{
            .requests_total = 2,
            .responses_total = 0,
            .requests_by_protocol = .{ 2, 0, 0, 0, 0, 0 },
            .requests_by_family = .{ 2, 0, 0 },
            .requests_by_qtype = .{ 2, 0, 0, 0, 0, 0, 0, 0, 0 },
            .responses_by_rcode = @as([6]u64, @splat(0)),
            .request_duration = .{},
            .request_size = .{ .counts = .{ 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .sum_bytes = 192, .count = 2 },
            .response_size = .{ .counts = .{ 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .sum_bytes = 384, .count = 2 },
        },
        .listeners = try allocator.alloc(metrics.ListenerSnapshot, 0),
        .upstreams = try allocator.alloc(metrics.UpstreamSnapshot, 1),
        .upstream_groups = try allocator.alloc(metrics.UpstreamGroupSnapshot, 0),
        .resources = try allocator.alloc(metrics.ResourceSnapshot, 1),
        .refresh = .{
            .queue_depth = 4,
            .active = 2,
            .queue_total = 8,
            .processed_total = 6,
            .rejected_total = 1,
            .coalesced_total = 3,
            .peak_payload_bytes = 321,
            .payload_limit_bytes = 4096,
            .payload_rejected_total = 1,
            .stored_total = 4,
        },
        .rules = .{
            .evaluations_request = 0,
            .evaluations_response = 0,
            .matched_request = 0,
            .matched_response = 0,
            .no_match_request = 0,
            .no_match_response = 0,
            .hits = try allocator.alloc(metrics.RuleHitSnapshot, 0),
        },
        .actions = .{
            .forward = 4,
            .forward_by_upstream = try allocator.alloc(metrics.NamedCounterSnapshot, 1),
            .reject = 2,
            .reject_by_rcode = .{ 0, 1, 1, 0, 0, 0 },
            .drop = 1,
            .reply = 0,
            .modify = 0,
            .continue_count = 0,
        },
        .cache = .{
            .hits = 5,
            .misses = 2,
            .policy_invalid_misses = 1,
            .expired_misses = 1,
            .stale_hits = 0,
            .prefetch_hits = 0,
            .uncacheable = 3,
            .evictions = 1,
            .entries = 2,
            .total_bytes = 640,
        },
        .top_domains = try makeTopDomains(allocator),
    };
    defer snapshot.deinit(allocator);

    snapshot.upstreams[0] = .{
        .name = "cloudflare-doh",
        .protocol = "doh2",
        .requests_total = 12,
        .responses_by_rcode = .{ 10, 1, 1, 0, 0, 0 },
        .request_duration = .{
            .counts = .{ 0, 0, 0, 2, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            .sum_ns = 90 * std.time.ns_per_ms,
            .count = 6,
        },
        .lane_queue_wait = .{
            .counts = .{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            .sum_ns = 2 * std.time.ns_per_ms,
            .count = 1,
        },
        .lane_completion_latency = .{
            .counts = .{ 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            .sum_ns = 8 * std.time.ns_per_ms,
            .count = 2,
        },
        .latency_ewma_ms = 12.5,
        .inflight = 2,
        .failures_total = 2,
        .success_total = 10,
        .canceled_total = 1,
        .penalty_ms = 30,
        .circuit_state = .half_open,
        .circuit_open_total = 3,
        .timeout_total = 1,
        .timeout_ratio_x10000 = 833,
        .error_ratio_x10000 = 833,
        .fd_quota_exceeded_total = 1,
        .system_fd_quota_exceeded_total = 0,
        .socket_buffer_exhausted_total = 1,
        .allocator_out_of_memory_total = 0,
        .upstream_overload_total = 1,
        .other_error_total = 0,
        .connection_reuse_total = 8,
        .runtime_state = .warm,
        .runtime_generation = 2,
        .runtime_driver_count = 1,
        .runtime_lane_count = 1,
        .runtime_last_used_ns = 5 * std.time.ns_per_s,
        .runtime_warm_total = 1,
        .runtime_create_fail_total = 0,
        .runtime_pressure_count = 3,
        .runtime_wait = .{ .watches = 7, .ready_objects = 2, .retiring_watches = 3, .fallback_reasons = .{ 0, 1, 0 }, .migrating_instances = .{ 0, 0, 0, 1, 0, 0 }, .backend_instances = .{ 0, 0, 0, 0, 2, 0 }, .fallback_instances = .{ 0, 0, 0, 0, 1, 0 }, .backend_calls = .{ 0, 1, 0, 0, 2, 0 }, .calls = 3, .ready_entries = 3, .empty_returns = 1, .errors = 1, .fd_samples = 9, .fd_peak = 4 },
    };
    snapshot.actions.forward_by_upstream[0] = .{ .name = "cloudflare-doh", .total = 4 };
    snapshot.resources[0] = .{
        .name = "geoip-cn",
        .resource_type = "domain_set",
        .format = "sing_box",
        .status = "ready",
        .entries = 128,
        .snapshot_bytes = 4096,
        .snapshot_container_bytes = 256,
        .snapshot_matcher_core_bytes = 1024,
        .snapshot_matcher_index_bytes = 512,
        .snapshot_string_bytes = 128,
        .snapshot_regex_bytes = 64,
        .snapshot_addr_bytes = 32,
        .snapshot_rule_bytes = 1536,
        .snapshot_lookup_index_bytes = 544,
        .build_peak_bytes = 8192,
        .reload_overlap_bytes = 6144,
        .last_update_timestamp = 1_710_000_000,
        .updates_ok = 3,
        .updates_error = 0,
        .pending_remote_refresh = false,
    };

    var prom = BufferWriter.init(allocator);
    defer prom.deinit();
    try metrics_format.formatPrometheus(snapshot, &prom);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_dns_requests_total 2") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_dns_request_size_bytes_bucket{le=\"256\"} 2") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_action_forward_total{upstream=\"cloudflare-doh\"} 4") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_action_reject_total{rcode=\"NXDOMAIN\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_top_domain_queries") == null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_requests_total{upstream=\"cloudflare-doh\",protocol=\"doh2\"} 12") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_circuit_state{upstream=\"cloudflare-doh\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_connection_reuse_total{upstream=\"cloudflare-doh\"} 8") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_state{upstream=\"cloudflare-doh\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_generation{upstream=\"cloudflare-doh\"} 2") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_driver_count{upstream=\"cloudflare-doh\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_last_used_seconds{upstream=\"cloudflare-doh\"} 5.000000") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_pressure_count{upstream=\"cloudflare-doh\"} 3") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_lane_queue_wait_seconds_count{upstream=\"cloudflare-doh\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_lane_completion_latency_seconds_count{upstream=\"cloudflare-doh\"} 2") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_canceled_total{upstream=\"cloudflare-doh\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_timeout_ratio{upstream=\"cloudflare-doh\"} 0.0833") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_transport_errors_total{upstream=\"cloudflare-doh\",reason=\"fd_quota_exceeded\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_transport_errors_total{upstream=\"cloudflare-doh\",reason=\"upstream_overload\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_refresh_active 2") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_refresh_peak_payload_bytes 321") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_refresh_payload_limit_bytes 4096") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_refresh_payload_rejected_total 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_refresh_stored_total 4") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_cache_bytes 640") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_cache_uncacheable_total 3") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_resource_snapshot_bytes{resource_name=\"geoip-cn\",type=\"domain_set\",format=\"sing_box\"} 4096") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_resource_snapshot_component_bytes{resource_name=\"geoip-cn\",type=\"domain_set\",format=\"sing_box\",component=\"matcher_index\"} 512") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_resource_build_peak_bytes{resource_name=\"geoip-cn\"} 8192") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_resource_reload_overlap_bytes{resource_name=\"geoip-cn\"} 6144") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_engine_") == null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_execution_") == null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_process_open_fds 48") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_process_threads 97") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_process_peak_resident_memory_bytes 134217728\n") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_queue_capacity 128") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_queue_high_water 9") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_queue_slot_bytes 2048") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_queue_bytes 262144") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_dropped_total{level=\"debug\"} 4") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_dropped_total{level=\"warn\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_dropped_total{level=\"error\"} 3") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_slow_sink_total 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_logger_sink_write_error_total 3") != null);

    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_calls_total{upstream=\"cloudflare-doh\"} 3") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_ready_entries_total{upstream=\"cloudflare-doh\"} 3") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_empty_returns_total{upstream=\"cloudflare-doh\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_errors_total{upstream=\"cloudflare-doh\"} 1") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_fd_samples_total{upstream=\"cloudflare-doh\"} 9") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_fd_peak{upstream=\"cloudflare-doh\"} 4") != null);

    var json = BufferWriter.init(allocator);
    defer json.deinit();
    try metrics_format_json.formatJson(snapshot, &json);
    try expectOutputFailurePropagation(snapshot);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json.list.items, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(f64, 128), parsed.value.object.get("server").?.object.get("memory_peak_rss_mb").?.float);
    const upstream_json = parsed.value.object.get("upstreams").?.object.get("cloudflare-doh").?.object;
    try std.testing.expect(upstream_json.get("runtime").? == .object);
    const wait_json = upstream_json.get("runtime").?.object.get("wait").?.object;
    try std.testing.expectEqual(@as(i64, 3), wait_json.get("calls").?.integer);
    try std.testing.expectEqual(@as(i64, 3), wait_json.get("ready_entries").?.integer);
    try std.testing.expectEqual(@as(i64, 1), wait_json.get("empty_returns").?.integer);
    try std.testing.expectEqual(@as(i64, 1), wait_json.get("errors").?.integer);
    try std.testing.expectEqual(@as(i64, 9), wait_json.get("fd_samples").?.integer);
    try std.testing.expectEqual(@as(i64, 4), wait_json.get("fd_peak").?.integer);
    try std.testing.expectEqual(@as(i64, 7), wait_json.get("watches").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_watches{upstream=\"cloudflare-doh\"} 7") != null);
    try std.testing.expectEqual(@as(i64, 2), wait_json.get("ready_objects").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_ready_objects{upstream=\"cloudflare-doh\"} 2") != null);
    try std.testing.expectEqual(@as(i64, 3), wait_json.get("retiring_watches").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_retiring_watches{upstream=\"cloudflare-doh\"} 3") != null);
    try std.testing.expectEqual(@as(i64, 2), wait_json.get("backend_calls").?.object.get("poll").?.integer);
    try std.testing.expectEqual(@as(i64, 2), wait_json.get("backend_instances").?.object.get("poll").?.integer);
    try std.testing.expectEqual(@as(i64, 1), wait_json.get("fallback_reasons").?.object.get("unsupported_provider").?.integer);
    try std.testing.expectEqual(@as(i64, 1), wait_json.get("migrating_instances").?.object.get("iocp").?.integer);
    try std.testing.expect(std.mem.find(u8, json.list.items, "stream_backend") == null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "stream_backend") == null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_event_backend_fallback_reason_instances{upstream=\"cloudflare-doh\",reason=\"unsupported_provider\"} 1") != null);
    try std.testing.expectEqual(@as(i64, 1), wait_json.get("fallback_instances").?.object.get("poll").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_event_backend_instances{upstream=\"cloudflare-doh\",backend=\"poll\"} 2") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_backend_calls_total{upstream=\"cloudflare-doh\",backend=\"poll\"} 2") != null);

    try std.testing.expect(upstream_json.get("responses_by_rcode").? == .object);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"engine\":") == null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"uptime\":\"10s\"") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"uptime_seconds\":") == null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"inflight\":3") == null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"upstreams\":{") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"cloudflare-doh\":{") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"connection_reuse_total\":8") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"peak_payload_bytes\":321") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"stored_total\":4") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"cache\":{\"hits\":5,\"misses\":2,\"policy_invalid_misses\":1,\"expired_misses\":1") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"runtime\":{\"state\":\"warm\",\"generation\":2,\"driver_count\":1,\"lane_count\":1,\"inflight\":2,\"last_used_seconds\":5.000000,\"warm_total\":1,\"create_fail_total\":0,\"pressure_count\":3,\"wait\":{\"calls\":3,\"ready_entries\":3,\"empty_returns\":1,\"errors\":1,\"fd_samples\":9,\"fd_peak\":4,\"backend_calls\":") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"canceled_total\":1") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"lane_queue_wait_avg_ms\":2") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"lane_completion_latency_count\":2") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"circuit\":\"half_open\"") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"success_rate\":\"83.3%\"") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"timeout_ratio_percent\":8.33") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"fd_quota_exceeded_total\":1") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"upstream_overload_total\":1") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"open_fds\":48") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"threads\":97") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"logger\":{\"enabled\":true,\"queue_capacity\":128,\"queue_depth\":3,\"queue_high_water\":9,\"queue_slot_bytes\":2048,\"queue_bytes\":262144") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"dropped_debug_total\":4") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"dropped_warn_total\":1") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"dropped_error_total\":3") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"slow_sink_total\":1") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"sink_write_error_total\":3") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"execution_") == null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"top_domains\":[") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"domain\":\"www.google.com\"") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"snapshot_bytes\":4096") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"snapshot_components\":{\"container\":256,\"matcher_core\":1024,\"matcher_index\":512") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"build_peak_bytes\":8192") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"reload_overlap_bytes\":6144") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"last_update_timestamp\":") == null);
    const last_update_time = parsed.value.object.get("resources").?.object.get("geoip-cn").?.object.get("last_update_time").?.string;
    var time_buffer: [32]u8 = undefined;
    const expected_time = try @import("wizdns").platform.compat.time.formatEpochSecondsLocal(&time_buffer, snapshot.resources[0].last_update_timestamp);
    try std.testing.expectEqualStrings(expected_time, last_update_time);
}

test "global.metrics_format: prometheus labels escape configured names" {
    const allocator = std.testing.allocator;

    var snapshot = metrics.MetricsSnapshot{
        .server = .{
            .version = "0.1.0",
            .os = "linux",
            .arch = "x86_64",
            .zig_version_major = 0,
            .zig_version_minor = 16,
            .zig_version_patch = 0,
            .uptime_seconds = 1,
        },
        .process = .{},
        .dns = .{
            .requests_total = 0,
            .responses_total = 0,
            .requests_by_protocol = @as([6]u64, @splat(0)),
            .requests_by_family = @as([3]u64, @splat(0)),
            .requests_by_qtype = @as([9]u64, @splat(0)),
            .responses_by_rcode = @as([6]u64, @splat(0)),
            .request_duration = .{},
            .request_size = .{},
            .response_size = .{},
        },
        .listeners = try allocator.alloc(metrics.ListenerSnapshot, 1),
        .upstreams = try allocator.alloc(metrics.UpstreamSnapshot, 1),
        .upstream_groups = try allocator.alloc(metrics.UpstreamGroupSnapshot, 1),
        .resources = try allocator.alloc(metrics.ResourceSnapshot, 1),
        .rules = .{
            .evaluations_request = 0,
            .evaluations_response = 0,
            .matched_request = 0,
            .matched_response = 0,
            .no_match_request = 0,
            .no_match_response = 0,
            .hits = try allocator.alloc(metrics.RuleHitSnapshot, 1),
        },
        .actions = .{
            .forward = 0,
            .forward_by_upstream = try allocator.alloc(metrics.NamedCounterSnapshot, 1),
            .reject = 0,
            .reject_by_rcode = @as([6]u64, @splat(0)),
            .drop = 0,
            .reply = 0,
            .modify = 0,
            .continue_count = 0,
        },
        .top_domains = &.{},
    };
    defer snapshot.deinit(allocator);

    const listener_name = "listener\"quote\\slash\nline";
    const upstream_name = "up\"stream\\x";
    const group_name = "group\nname";
    const resource_name = "resource\"name";
    const rule_name = "rule\\name";

    snapshot.server.instance_id = @splat(0xab);
    snapshot.listeners[0] = .{
        .runtime_generation = 7,
        .name = listener_name,
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 53,
        .requests = 1,
        .responses = 0,
        .request_duration = .{},
        .runtime = .{
            .wait = .{ .watches = 12, .ready_objects = 4, .retiring_watches = 5, .backend_calls = .{ 0, 9, 0, 0, 0, 0 }, .calls = 9, .ready_entries = 11, .empty_returns = 2, .errors = 1, .fd_samples = 54, .fd_peak = 8 },
            .packet_buffer_allocated = 3,
            .packet_buffer_bytes = 15_264,
            .h2_stream_capacity = 16,
            .h2_stream_used = 9,
            .h2_stream_rejected = 3,
            .quic_native_capacity_bytes = 1024,
            .quic_native_used_bytes = 256,
            .quic_native_rejected = 3,
            .quic_stream_capacity = 32,
            .quic_stream_used = 13,
            .quic_stream_rejected = 7,
            .quic_id_range_capacity = 32,
            .quic_id_range_used = 5,
            .quic_id_range_rejected = 2,
        },
    };
    snapshot.upstreams[0] = .{
        .name = upstream_name,
        .quic_native_capacity_bytes = 4096,
        .quic_native_used_bytes = 512,
        .quic_native_rejected = 2,
        .protocol = "doh2",
        .requests_total = 1,
        .request_duration = .{},
    };
    snapshot.upstream_groups[0] = .{
        .name = group_name,
        .strategy = "round_robin",
        .requests_total = 1,
        .members = try allocator.alloc(metrics.UpstreamGroupMemberSnapshot, 1),
    };
    snapshot.upstream_groups[0].members[0] = .{ .name = upstream_name, .selected_total = 1 };
    snapshot.resources[0] = .{
        .name = resource_name,
        .resource_type = "domain_set",
        .format = "text",
        .status = "ready",
        .entries = 1,
        .snapshot_bytes = 32,
        .build_peak_bytes = 64,
        .reload_overlap_bytes = 48,
        .last_update_timestamp = 0,
        .updates_ok = 1,
        .updates_error = 0,
        .pending_remote_refresh = false,
    };
    snapshot.rules.hits[0] = .{ .index = 0, .name = rule_name, .hits = 1 };
    snapshot.actions.forward_by_upstream[0] = .{ .name = upstream_name, .total = 1 };

    var prom = BufferWriter.init(allocator);
    defer prom.deinit();
    try metrics_format.formatPrometheus(snapshot, &prom);

    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_wait_fd_peak{") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_poll_calls_total") == null);
    var json = BufferWriter.init(allocator);
    defer json.deinit();
    try metrics_format_json.formatJson(snapshot, &json);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"wait\":{\"calls\":9,\"ready_entries\":11,\"empty_returns\":2,\"errors\":1,\"fd_samples\":54,\"fd_peak\":8,\"backend_calls\":") != null);
    try std.testing.expect(std.mem.find(u8, json.list.items, "\"poll_calls\"") == null);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json.list.items, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("abababababababababababababababab", parsed.value.object.get("server").?.object.get("instance_id").?.string);
    try std.testing.expectEqual(@as(i64, 7), parsed.value.object.get("listeners").?.object.get(listener_name).?.object.get("runtime_generation").?.integer);
    const listener_runtime = parsed.value.object.get("listeners").?.object.get(listener_name).?.object.get("connections").?.object.get("runtime").?.object;
    inline for (.{ .{ "h2_stream", @as(i64, 16), @as(i64, 9), @as(i64, 3) }, .{ "quic_stream", @as(i64, 32), @as(i64, 13), @as(i64, 7) }, .{ "quic_id_range", @as(i64, 32), @as(i64, 5), @as(i64, 2) } }) |resource| {
        inline for (.{ .{ "capacity", resource[1] }, .{ "used", resource[2] }, .{ "rejected", resource[3] } }) |entry| {
            try std.testing.expectEqual(entry[1], listener_runtime.get(resource[0] ++ "_" ++ entry[0]).?.integer);
            const metric = "wizdns_listener_runtime_" ++ resource[0] ++ "_" ++ entry[0] ++ (if (comptime std.mem.eql(u8, entry[0], "rejected")) "_total" else "");
            const expected = try std.testing.allocator.print(metric ++ "{{listener=\"listener\\\"quote\\\\slash\\nline\",protocol=\"udp\"}} {d}", .{entry[1]});
            defer std.testing.allocator.free(expected);
            try std.testing.expect(std.mem.find(u8, prom.list.items, expected) != null);
        }
    }
    const upstream_native = parsed.value.object.get("upstreams").?.object.get(upstream_name).?.object;
    inline for (.{ .{ "capacity_bytes", @as(i64, 1024), @as(i64, 4096) }, .{ "used_bytes", @as(i64, 256), @as(i64, 512) }, .{ "rejected", @as(i64, 3), @as(i64, 2) } }) |entry| {
        try std.testing.expectEqual(entry[1], listener_runtime.get("quic_native_" ++ entry[0]).?.integer);
        try std.testing.expectEqual(entry[2], upstream_native.get("quic_native_" ++ entry[0]).?.integer);
        const suffix = entry[0] ++ (if (comptime std.mem.eql(u8, entry[0], "rejected")) "_total" else "");
        try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_quic_native_" ++ suffix ++ "{") != null);
        try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_quic_native_" ++ suffix ++ "{") != null);
    }
    const wait = listener_runtime.get("wait").?.object;
    try std.testing.expectEqual(@as(i64, 54), wait.get("fd_samples").?.integer);
    try std.testing.expectEqual(@as(i64, 8), wait.get("fd_peak").?.integer);
    try std.testing.expectEqual(@as(i64, 12), wait.get("watches").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_wait_watches{listener=\"listener\\\"quote\\\\slash\\nline\",protocol=\"udp\"} 12") != null);
    try std.testing.expectEqual(@as(i64, 4), wait.get("ready_objects").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_wait_ready_objects{listener=\"listener\\\"quote\\\\slash\\nline\",protocol=\"udp\"} 4") != null);
    try std.testing.expectEqual(@as(i64, 5), wait.get("retiring_watches").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_wait_retiring_watches{listener=\"listener\\\"quote\\\\slash\\nline\",protocol=\"udp\"} 5") != null);
    try std.testing.expectEqual(@as(i64, 9), wait.get("backend_calls").?.object.get("epoll").?.integer);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "listener=\"listener\\\"quote\\\\slash\\nline\"") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_packet_buffer_allocated{listener=\"listener\\\"quote\\\\slash\\nline\",protocol=\"udp\"} 3") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_packet_buffer_bytes{listener=\"listener\\\"quote\\\\slash\\nline\",protocol=\"udp\"} 15264") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "upstream=\"up\\\"stream\\\\x\"") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "group=\"group\\nname\"") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "resource_name=\"resource\\\"name\"") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "rule_name=\"rule\\\\name\"") != null);
}

test "listener wait snapshot aggregation sums counters but preserves per-wait peak" {
    const adapters = ti.observability.metrics_runtime_snapshot;
    var left: @import("wizdns").runtime.metrics.RuntimeMetrics = .{};
    left.wait.begin(2, .epoll);
    left.wait.end(1);
    var right: @import("wizdns").runtime.metrics.RuntimeMetrics = .{};
    right.wait.begin(5, .poll);
    right.wait.end(null);
    right.wait.begin(3, .poll);
    right.wait.end(0);
    var instance_left = @import("wizdns").runtime.wait_metrics.Instance.init(&left.wait, .{ .backend = .epoll });
    defer instance_left.deinit();
    var instance_right = @import("wizdns").runtime.wait_metrics.Instance.init(&right.wait, .{ .backend = .poll, .fallback = .unsupported_provider });
    defer instance_right.deinit();
    const result = adapters.mergeListenerRuntimeSnapshot(
        adapters.fromRuntimeMetricsSnapshot(left.snapshot(.{})),
        adapters.fromRuntimeMetricsSnapshot(right.snapshot(.{})),
    );
    try std.testing.expectEqual(@as(u64, 3), result.wait.calls);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1, 0, 0, 1, 0 }, &result.wait.backend_instances);
    try std.testing.expectEqualSlices(u64, &.{ 0, 0, 0, 0, 1, 0 }, &result.wait.fallback_instances);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1, 0 }, &result.wait.fallback_reasons);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1, 0, 0, 2, 0 }, &result.wait.backend_calls);
    try std.testing.expectEqual(@as(u64, 10), result.wait.fd_samples);
    try std.testing.expectEqual(@as(u64, 5), result.wait.fd_peak);
    try std.testing.expectEqual(@as(u64, 1), result.wait.ready_entries);
    try std.testing.expectEqual(@as(u64, 1), result.wait.empty_returns);
    try std.testing.expectEqual(@as(u64, 1), result.wait.errors);
}

test "listener owner gauges sum current sources without taking peaks" {
    const adapters = ti.observability.metrics_runtime_snapshot;
    const result = adapters.mergeListenerRuntimeSnapshot(
        .{ .quic_native_capacity_bytes = 1024, .quic_native_used_bytes = 128, .quic_native_rejected = 2, .wait = .{ .watches = 7, .ready_objects = 2, .retiring_watches = 3 }, .h2_stream_capacity = 16, .h2_stream_used = 9, .h2_stream_rejected = 3, .quic_stream_capacity = 32, .quic_stream_used = 13, .quic_stream_rejected = 7, .quic_id_range_capacity = 32, .quic_id_range_used = 5, .quic_id_range_rejected = 2 },
        .{ .wait = .{ .watches = 11, .ready_objects = 5, .retiring_watches = 4 } },
    );
    try std.testing.expectEqual(@as(usize, 16), result.h2_stream_capacity);
    try std.testing.expectEqual(@as(usize, 9), result.h2_stream_used);
    try std.testing.expectEqual(@as(u64, 3), result.h2_stream_rejected);
    try std.testing.expectEqual(@as(usize, 1024), result.quic_native_capacity_bytes);
    try std.testing.expectEqual(@as(usize, 128), result.quic_native_used_bytes);
    try std.testing.expectEqual(@as(u64, 2), result.quic_native_rejected);
    try std.testing.expectEqual(@as(usize, 32), result.quic_stream_capacity);
    try std.testing.expectEqual(@as(usize, 13), result.quic_stream_used);
    try std.testing.expectEqual(@as(u64, 7), result.quic_stream_rejected);
    try std.testing.expectEqual(@as(usize, 32), result.quic_id_range_capacity);
    try std.testing.expectEqual(@as(usize, 5), result.quic_id_range_used);
    try std.testing.expectEqual(@as(u64, 2), result.quic_id_range_rejected);
    try std.testing.expectEqual(@as(u64, 18), result.wait.watches);
    try std.testing.expectEqual(@as(u64, 7), result.wait.ready_objects);
    try std.testing.expectEqual(@as(u64, 7), result.wait.retiring_watches);
    const removed = adapters.mergeListenerRuntimeSnapshot(.{}, .{});
    try std.testing.expectEqual(@as(u64, 0), removed.wait.watches);
    try std.testing.expectEqual(@as(u64, 0), removed.wait.ready_objects);
    try std.testing.expectEqual(@as(u64, 0), removed.wait.retiring_watches);
}

test "global.metrics_format: management owner metrics remain separate from DNS listener and upstream scopes" {
    const allocator = std.testing.allocator;
    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &.{}, &.{}, &.{});
    defer collector.deinit();
    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 0), snapshot.management_wait.calls);
    snapshot.management_wait = .{
        .calls = 11,
        .ready_entries = 9,
        .empty_returns = 1,
        .errors = 2,
        .fd_samples = 43,
        .fd_peak = 8,
        .watches = 6,
        .ready_objects = 4,
        .retiring_watches = 3,
        .backend_calls = .{ 0, 10, 0, 0, 1, 0 },
        .backend_instances = .{ 0, 0, 0, 0, 1, 0 },
        .fallback_instances = .{ 0, 0, 0, 0, 1, 0 },
        .migrating_instances = .{ 0, 0, 0, 0, 1, 0 },
        .fallback_reasons = .{ 1, 0, 0 },
    };
    var prom = BufferWriter.init(allocator);
    defer prom.deinit();
    try metrics_format.formatPrometheus(snapshot, &prom);
    var json = BufferWriter.init(allocator);
    defer json.deinit();
    try metrics_format_json.formatJson(snapshot, &json);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json.list.items, .{});
    defer parsed.deinit();
    const wait = parsed.value.object.get("management").?.object.get("wait").?.object;
    inline for (.{
        .{ "calls", "calls_total", 11 },
        .{ "ready_entries", "ready_entries_total", 9 },
        .{ "empty_returns", "empty_returns_total", 1 },
        .{ "errors", "errors_total", 2 },
        .{ "fd_samples", "fd_samples_total", 43 },
        .{ "fd_peak", "fd_peak", 8 },
        .{ "watches", "watches", 6 },
        .{ "ready_objects", "ready_objects", 4 },
        .{ "retiring_watches", "retiring_watches", 3 },
    }) |field| {
        try std.testing.expectEqual(@as(i64, field[2]), wait.get(field[0]).?.integer);
        try std.testing.expect(std.mem.find(u8, prom.list.items, std.fmt.comptimePrint("wizdns_management_runtime_wait_{s} {d}\n", .{ field[1], field[2] })) != null);
    }
    try std.testing.expectEqual(@as(i64, 10), wait.get("backend_calls").?.object.get("epoll").?.integer);
    inline for (.{ "backend_instances", "fallback_instances", "migrating_instances" }) |field| {
        try std.testing.expectEqual(@as(i64, 1), wait.get(field).?.object.get("poll").?.integer);
    }
    try std.testing.expectEqual(@as(i64, 1), wait.get("fallback_reasons").?.object.get("unsupported_backend").?.integer);
    for ([_][]const u8{
        "wizdns_management_runtime_wait_backend_calls_total{backend=\"epoll\"} 10\n",
        "wizdns_management_runtime_event_backend_instances{backend=\"poll\"} 1\n",
        "wizdns_management_runtime_event_backend_fallback_instances{backend=\"poll\"} 1\n",
        "wizdns_management_runtime_event_backend_migrating_instances{backend=\"poll\"} 1\n",
        "wizdns_management_runtime_event_backend_fallback_reason_instances{reason=\"unsupported_backend\"} 1\n",
    }) |line| try std.testing.expect(std.mem.find(u8, prom.list.items, line) != null);
    try std.testing.expectEqual(@as(usize, 0), parsed.value.object.get("listeners").?.object.count());
    try std.testing.expectEqual(@as(usize, 0), parsed.value.object.get("upstreams").?.object.count());
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_runtime_wait_calls_total") == null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_upstream_runtime_wait_calls_total") == null);
    try expectOutputFailurePropagation(snapshot);
}
