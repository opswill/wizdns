// observability/metrics_snapshots.zig - metrics snapshot DTOs and ownership helpers

const std = @import("std");
const cache_mod = @import("../cache/mod.zig");
const buckets = @import("metrics_buckets.zig");
const runtime_snapshot = @import("metrics_runtime_snapshot.zig");

const DurationHistogramSnapshot = buckets.DurationHistogramSnapshot;
const SizeHistogramSnapshot = buckets.SizeHistogramSnapshot;
const FAMILY_BUCKET_COUNT = buckets.FAMILY_BUCKET_COUNT;
const QTYPE_BUCKET_COUNT = buckets.QTYPE_BUCKET_COUNT;
const RCODE_BUCKET_COUNT = buckets.RCODE_BUCKET_COUNT;
const PROTOCOL_BUCKET_COUNT = buckets.PROTOCOL_BUCKET_COUNT;
const LISTENER_CLOSE_REASON_BUCKET_COUNT = buckets.LISTENER_CLOSE_REASON_BUCKET_COUNT;
const DURATION_BUCKETS_MS = buckets.DURATION_BUCKETS_MS;
const SIZE_BUCKETS_BYTES = buckets.SIZE_BUCKETS_BYTES;

pub const ListenerSnapshot = struct {
    name: []const u8,
    protocol: []const u8,
    address: []const u8,
    port: u16,
    requests: u64,
    responses: u64,
    requests_by_family: [FAMILY_BUCKET_COUNT]u64 = @splat(0),
    requests_by_qtype: [QTYPE_BUCKET_COUNT]u64 = @splat(0),
    responses_by_rcode: [RCODE_BUCKET_COUNT]u64 = @splat(0),
    request_duration: DurationHistogramSnapshot,
    runtime: ?runtime_snapshot.ListenerRuntimeSnapshot = null,
    runtime_generation: u64 = 0,
    connections_active: u64 = 0,
    connections_total: u64 = 0,
    connections_peak: u64 = 0,
    close_reasons: [LISTENER_CLOSE_REASON_BUCKET_COUNT]u64 = @splat(0),
};

pub const LoggerSnapshot = struct {
    enabled: bool = false,
    queue_capacity: usize = 0,
    queue_depth: usize = 0,
    queue_high_water: usize = 0,
    queue_slot_bytes: usize = 0,
    queue_bytes: u64 = 0,
    dropped_debug_total: u64 = 0,
    dropped_info_total: u64 = 0,
    dropped_warn_total: u64 = 0,
    dropped_error_total: u64 = 0,
    slow_sink_total: u64 = 0,
    sink_write_error_total: u64 = 0,
};

pub const UpstreamGroupMemberSnapshot = struct {
    name: []const u8,
    selected_total: u64,
};

pub const UpstreamCircuitState = enum(u8) {
    closed,
    half_open,
    open,

    pub fn asString(self: UpstreamCircuitState) []const u8 {
        return switch (self) {
            .closed => "closed",
            .half_open => "half_open",
            .open => "open",
        };
    }

    pub fn asGauge(self: UpstreamCircuitState) u8 {
        return switch (self) {
            .closed => 0,
            .half_open => 1,
            .open => 2,
        };
    }
};

pub const UpstreamRuntimeState = enum(u8) {
    cold,
    warm,
    hot,
    draining,

    pub fn asString(self: UpstreamRuntimeState) []const u8 {
        return switch (self) {
            .cold => "cold",
            .warm => "warm",
            .hot => "hot",
            .draining => "draining",
        };
    }

    pub fn asGauge(self: UpstreamRuntimeState) u8 {
        return @backingInt(self);
    }
};

pub const UpstreamSnapshot = struct {
    name: []const u8,
    protocol: []const u8,
    requests_total: u64,
    responses_by_rcode: [RCODE_BUCKET_COUNT]u64 = @splat(0),
    request_duration: DurationHistogramSnapshot,
    lane_queue_wait: DurationHistogramSnapshot = .{},
    lane_completion_latency: DurationHistogramSnapshot = .{},
    latency_ewma_ms: f64 = 0,
    inflight: usize = 0,
    quic_native_capacity_bytes: usize = 0,
    quic_native_used_bytes: usize = 0,
    quic_native_rejected: u64 = 0,
    target_concurrency: usize = 0,
    budget_rejected_total: u64 = 0,
    failures_total: u64 = 0,
    success_total: u64 = 0,
    canceled_total: u64 = 0,
    penalty_ms: u64 = 0,
    circuit_state: UpstreamCircuitState = .closed,
    circuit_open_total: u64 = 0,
    timeout_total: u64 = 0,
    timeout_ratio_x10000: u32 = 0,
    error_ratio_x10000: u32 = 0,
    fd_quota_exceeded_total: u64 = 0,
    system_fd_quota_exceeded_total: u64 = 0,
    socket_buffer_exhausted_total: u64 = 0,
    allocator_out_of_memory_total: u64 = 0,
    upstream_overload_total: u64 = 0,
    other_error_total: u64 = 0,
    connection_reuse_total: u64 = 0,
    runtime_state: UpstreamRuntimeState = .cold,
    runtime_generation: u64 = 0,
    runtime_driver_count: usize = 0,
    runtime_lane_count: usize = 0,
    runtime_last_used_ns: u64 = 0,
    runtime_wait: @import("../runtime/wait_metrics.zig").Snapshot = .{},
    runtime_warm_total: u64 = 0,
    runtime_create_fail_total: u64 = 0,
    runtime_pressure_count: u64 = 0,
    transport_connection_budget_target: usize = 0,
    transport_peer_capacity_known_lanes: usize = 0,
    transport_peer_capacity_ready_lanes: usize = 0,
    transport_peer_stream_capacity_total: usize = 0,
};

pub const UpstreamGroupSnapshot = struct {
    name: []const u8,
    strategy: []const u8,
    requests_total: u64,
    members: []UpstreamGroupMemberSnapshot,
    race_submitted_total: u64 = 0,
    race_canceled_total: u64 = 0,
    race_winner_total: u64 = 0,
    race_winner_index_sum: u64 = 0,
    race_member_count_sum: u64 = 0,
    race_last_parallelism: usize = 0,
};

pub const ResourceSnapshot = struct {
    name: []const u8,
    resource_type: []const u8,
    format: []const u8,
    status: []const u8,
    entries: u64,
    snapshot_bytes: u64 = 0,
    snapshot_container_bytes: u64 = 0,
    snapshot_matcher_core_bytes: u64 = 0,
    snapshot_matcher_index_bytes: u64 = 0,
    snapshot_string_bytes: u64 = 0,
    snapshot_regex_bytes: u64 = 0,
    snapshot_addr_bytes: u64 = 0,
    snapshot_rule_bytes: u64 = 0,
    snapshot_lookup_index_bytes: u64 = 0,
    build_peak_bytes: u64 = 0,
    reload_overlap_bytes: u64 = 0,
    last_update_timestamp: i64,
    updates_ok: u64,
    updates_error: u64,
    pending_remote_refresh: bool,
};

pub const RefreshSnapshot = struct {
    queue_depth: usize = 0,
    active: usize = 0,
    queue_total: u64 = 0,
    processed_total: u64 = 0,
    rejected_total: u64 = 0,
    coalesced_total: u64 = 0,
    payload_bytes: u64 = 0,
    peak_payload_bytes: u64 = 0,
    payload_limit_bytes: u64 = 0,
    payload_rejected_total: u64 = 0,
    stored_total: u64 = 0,
    superseded_total: u64 = 0,
    uncacheable_total: u64 = 0,
    timeout_total: u64 = 0,
    canceled_total: u64 = 0,
    failed_total: u64 = 0,
};

pub const RuleHitSnapshot = struct {
    index: usize,
    name: []const u8,
    hits: u64,
};

pub const NamedCounterSnapshot = struct {
    name: []const u8,
    total: u64,
};

pub const TopDomainEntry = struct {
    rank: usize,
    domain: []const u8,
    queries: u64,
};

pub const ServerSnapshot = struct {
    instance_id: [16]u8 = @splat(0),
    version: []const u8,
    os: []const u8,
    arch: []const u8,
    zig_version_major: u32,
    zig_version_minor: u32,
    zig_version_patch: u32,
    uptime_seconds: u64,
};

pub const ProcessSnapshot = struct {
    available: bool = false,
    resident_memory_bytes: u64 = 0,
    peak_resident_memory_bytes: u64 = 0,
    virtual_memory_bytes: u64 = 0,
    open_fd_count: u64 = 0,
    fd_soft_limit: u64 = 0,
    fd_hard_limit: u64 = 0,
    fd_pressure_x10000: u32 = 0,
    thread_count: u64 = 0,
    socket_process_fd_quota_exceeded_total: u64 = 0,
    socket_system_fd_quota_exceeded_total: u64 = 0,
    socket_resource_exhausted_total: u64 = 0,
    socket_reuseport_enabled_total: u64 = 0,
    socket_reuseport_unsupported_total: u64 = 0,
    socket_reuseport_failed_total: u64 = 0,
    cpu_user_seconds_total: f64 = 0,
    cpu_system_seconds_total: f64 = 0,
    cpu_usage_percent_30s: f64 = 0,
    logical_cpu_count: usize = 1,
};

pub const DnsSnapshot = struct {
    requests_total: u64,
    responses_total: u64,
    requests_by_protocol: [PROTOCOL_BUCKET_COUNT]u64,
    requests_by_family: [FAMILY_BUCKET_COUNT]u64,
    requests_by_qtype: [QTYPE_BUCKET_COUNT]u64,
    responses_by_rcode: [RCODE_BUCKET_COUNT]u64,
    request_duration: DurationHistogramSnapshot,
    request_size: SizeHistogramSnapshot,
    response_size: SizeHistogramSnapshot,
};

pub const ActionsSnapshot = struct {
    forward: u64,
    forward_by_upstream: []NamedCounterSnapshot,
    reject: u64,
    reject_by_rcode: [RCODE_BUCKET_COUNT]u64,
    drop: u64,
    reply: u64,
    modify: u64,
    continue_count: u64,
};

pub const RulesSnapshot = struct {
    evaluations_request: u64,
    evaluations_response: u64,
    matched_request: u64,
    matched_response: u64,
    no_match_request: u64,
    no_match_response: u64,
    hits: []RuleHitSnapshot,
};

pub const MetricsSnapshot = struct {
    management_wait: @import("../runtime/wait_metrics.zig").Snapshot = .{},
    server: ServerSnapshot,
    process: ProcessSnapshot,
    logger: LoggerSnapshot = .{},
    dns: DnsSnapshot,
    listeners: []ListenerSnapshot,
    upstreams: []UpstreamSnapshot,
    upstream_groups: []UpstreamGroupSnapshot,
    resources: []ResourceSnapshot,
    refresh: ?RefreshSnapshot = null,
    rules: RulesSnapshot,
    actions: ActionsSnapshot,
    cache: ?cache_mod.packet_store.Stats = null,
    // The slice and every domain string are owned by this snapshot.
    top_domains: []TopDomainEntry,

    pub fn deinit(self: *MetricsSnapshot, allocator: std.mem.Allocator) void {
        allocator.free(self.listeners);
        allocator.free(self.upstreams);
        freeUpstreamGroups(allocator, self.upstream_groups);
        allocator.free(self.resources);
        allocator.free(self.actions.forward_by_upstream);
        allocator.free(self.rules.hits);
        freeOwnedTopDomains(allocator, self.top_domains);
    }
};

pub fn durationBucketUpperBoundMs(idx: usize) ?u64 {
    if (idx >= DURATION_BUCKETS_MS.len) return null;
    return DURATION_BUCKETS_MS[idx];
}

pub fn sizeBucketUpperBoundBytes(idx: usize) ?u64 {
    if (idx >= SIZE_BUCKETS_BYTES.len) return null;
    return SIZE_BUCKETS_BYTES[idx];
}

pub fn freeUpstreamGroups(allocator: std.mem.Allocator, groups: []UpstreamGroupSnapshot) void {
    for (groups) |group| {
        allocator.free(group.members);
    }
    allocator.free(groups);
}

pub fn freeOwnedTopDomains(allocator: std.mem.Allocator, domains: []TopDomainEntry) void {
    for (domains) |entry| {
        allocator.free(entry.domain);
    }
    allocator.free(domains);
}
