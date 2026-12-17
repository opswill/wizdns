// Runtime metrics collection, aggregation, and snapshotting.

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const config_types = @import("../config/mod.zig").types;
const platform = @import("../platform/mod.zig");
const cache_mod = @import("../cache/mod.zig");
const metrics_atomic = @import("metrics_atomic.zig");
const metrics_recording = @import("metrics_recording.zig");
const metrics_collector_snapshot = @import("metrics_collector_snapshot.zig");
const metrics_sources = @import("metrics_sources.zig");
const buckets = @import("metrics_buckets.zig");
const runtime_snapshot = @import("metrics_runtime_snapshot.zig");
const snapshots = @import("metrics_snapshots.zig");

const dns_resolve = platform.compat.dns_resolve;
const compat_time = platform.compat.time;

pub const TOP_DOMAIN_LIMIT = buckets.TOP_DOMAIN_LIMIT;

const DURATION_BUCKET_COUNT = buckets.DURATION_BUCKET_COUNT;
const SIZE_BUCKET_COUNT = buckets.SIZE_BUCKET_COUNT;
const PROTOCOL_BUCKET_COUNT = buckets.PROTOCOL_BUCKET_COUNT;
const FAMILY_BUCKET_COUNT = buckets.FAMILY_BUCKET_COUNT;
const QTYPE_BUCKET_COUNT = buckets.QTYPE_BUCKET_COUNT;
const RCODE_BUCKET_COUNT = buckets.RCODE_BUCKET_COUNT;
const LISTENER_CLOSE_REASON_BUCKET_COUNT = buckets.LISTENER_CLOSE_REASON_BUCKET_COUNT;

pub const ListenerProtocol = buckets.ListenerProtocol;
pub const AddressFamily = buckets.AddressFamily;
pub const QtypeBucket = buckets.QtypeBucket;
pub const RcodeBucket = buckets.RcodeBucket;
pub const ActionKind = buckets.ActionKind;
pub const RulePhase = buckets.RulePhase;
pub const ListenerCloseReason = buckets.ListenerCloseReason;
pub const DurationHistogramSnapshot = buckets.DurationHistogramSnapshot;
pub const SizeHistogramSnapshot = buckets.SizeHistogramSnapshot;
pub const ListenerRuntimeSnapshot = runtime_snapshot.ListenerRuntimeSnapshot;
pub const fromRuntimeMetricsSnapshot = runtime_snapshot.fromRuntimeMetricsSnapshot;
pub const fromRuntimeMetricsSnapshotWithQueues = runtime_snapshot.fromRuntimeMetricsSnapshotWithQueues;
pub const ListenerRuntimeSnapshotFn = metrics_sources.ListenerRuntimeSnapshotFn;
pub const ListenerSnapshot = snapshots.ListenerSnapshot;
pub const UpstreamGroupMemberSnapshot = snapshots.UpstreamGroupMemberSnapshot;
pub const UpstreamSnapshot = snapshots.UpstreamSnapshot;
pub const UpstreamGroupSnapshot = snapshots.UpstreamGroupSnapshot;
pub const ResourceSnapshot = snapshots.ResourceSnapshot;
pub const RefreshSnapshot = snapshots.RefreshSnapshot;
pub const RuleHitSnapshot = snapshots.RuleHitSnapshot;
pub const NamedCounterSnapshot = snapshots.NamedCounterSnapshot;
pub const TopDomainEntry = snapshots.TopDomainEntry;
pub const MetricsSnapshot = snapshots.MetricsSnapshot;
pub const durationBucketUpperBoundMs = snapshots.durationBucketUpperBoundMs;
pub const sizeBucketUpperBoundBytes = snapshots.sizeBucketUpperBoundBytes;

const metrics_process = @import("metrics_process.zig");
const metrics_top_domains = @import("metrics_top_domains.zig");
const initAtomicArray = metrics_atomic.initAtomicArray;

pub const UpstreamSnapshotFn = metrics_sources.UpstreamSnapshotFn;
pub const UpstreamGroupSnapshotFn = metrics_sources.UpstreamGroupSnapshotFn;
pub const ResourceSnapshotFn = metrics_sources.ResourceSnapshotFn;
pub const RefreshSnapshotFn = metrics_sources.RefreshSnapshotFn;
const ListenerRuntimeSource = metrics_sources.ListenerRuntimeSource;
const UpstreamSource = metrics_sources.UpstreamSource;
const UpstreamGroupSource = metrics_sources.UpstreamGroupSource;
const ResourceSnapshotSource = metrics_sources.ResourceSnapshotSource;
const RefreshSnapshotSource = metrics_sources.RefreshSnapshotSource;

const ListenerEntry = struct {
    name: []const u8,
    protocol: ListenerProtocol,
    address: []const u8,
    port: u16,
    requests_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    responses_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    requests_by_family: [FAMILY_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(FAMILY_BUCKET_COUNT),
    requests_by_qtype: [QTYPE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(QTYPE_BUCKET_COUNT),
    responses_by_rcode: [RCODE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(RCODE_BUCKET_COUNT),
    request_duration_counts: [DURATION_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(DURATION_BUCKET_COUNT),
    request_duration_sum_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    runtime_generation: u64 = 0,
    runtime_sources: [4]?ListenerRuntimeSource = .{ null, null, null, null },
    connections_active: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    connections_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    connections_peak: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    close_reason_counts: [LISTENER_CLOSE_REASON_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(LISTENER_CLOSE_REASON_BUCKET_COUNT),
};

pub const MetricsCollector = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    started_monotonic_ns: u64,
    instance_id: [16]u8,
    listeners: []ListenerEntry,
    listener_index: std.StringHashMap(usize),
    listener_runtime_mutex: std.Io.Mutex = .init,
    rule_names: [][]const u8,
    upstream_names: [][]const u8,
    upstream_action_forward_counts: []compat_atomic.Value(u64),
    upstream_action_index: std.StringHashMap(usize),
    upstream_sources: std.ArrayList(UpstreamSource),
    upstream_group_sources: std.ArrayList(UpstreamGroupSource),
    resource_source: ?ResourceSnapshotSource = null,
    refresh_source: ?RefreshSnapshotSource = null,
    // Collector storage outlives the management owners; no borrowed snapshot callback.
    management_wait: @import("../runtime/wait_metrics.zig").WaitMetrics = .{},

    requests_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    responses_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    requests_by_protocol: [PROTOCOL_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(PROTOCOL_BUCKET_COUNT),
    requests_by_family: [FAMILY_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(FAMILY_BUCKET_COUNT),
    requests_by_qtype: [QTYPE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(QTYPE_BUCKET_COUNT),
    responses_by_rcode: [RCODE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(RCODE_BUCKET_COUNT),

    request_duration_counts: [DURATION_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(DURATION_BUCKET_COUNT),
    request_duration_sum_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),

    request_size_counts: [SIZE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(SIZE_BUCKET_COUNT),
    request_size_sum_bytes: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),

    response_size_counts: [SIZE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(SIZE_BUCKET_COUNT),
    response_size_sum_bytes: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),

    action_forward_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    action_reject_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    action_reject_by_rcode: [RCODE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(RCODE_BUCKET_COUNT),
    action_drop_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    action_reply_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    action_modify_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    action_continue_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),

    evaluations_request_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    evaluations_response_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    matched_request_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    matched_response_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    no_match_request_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    no_match_response_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    rule_hits: []compat_atomic.Value(u64),
    top_domains: metrics_top_domains.TopDomainTracker = .{},
    process_sampler: metrics_process.ProcessSampler,

    packet_cache: ?*cache_mod.PacketCache = null,
    response_cache: ?*cache_mod.ResponseCache = null,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, listeners: []const config_types.Listener, rules: []const config_types.Rule, upstreams: []const config_types.Upstream) !*MetricsCollector {
        const self = try allocator.create(MetricsCollector);
        errdefer allocator.destroy(self);

        const listener_entries = try allocator.alloc(ListenerEntry, listeners.len);
        errdefer allocator.free(listener_entries);

        const rule_names = try allocator.alloc([]const u8, rules.len);
        errdefer allocator.free(rule_names);

        const rule_hits = try allocator.alloc(compat_atomic.Value(u64), rules.len);
        errdefer allocator.free(rule_hits);
        for (rule_hits) |*counter| {
            counter.* = compat_atomic.Value(u64).init(0);
        }

        const upstream_names = try allocator.alloc([]const u8, upstreams.len);
        errdefer allocator.free(upstream_names);

        const upstream_action_forward_counts = try allocator.alloc(compat_atomic.Value(u64), upstreams.len);
        errdefer allocator.free(upstream_action_forward_counts);
        for (upstream_action_forward_counts) |*counter| {
            counter.* = compat_atomic.Value(u64).init(0);
        }

        var process_sampler = try metrics_process.ProcessSampler.init(io);
        errdefer process_sampler.deinit();

        var instance_id: [16]u8 = undefined;
        platform.compat.random.bytes(&instance_id);
        self.* = .{
            .instance_id = instance_id,
            .allocator = allocator,
            .io = io,
            .started_monotonic_ns = compat_time.monotonicNs(),
            .listeners = listener_entries,
            .listener_index = std.StringHashMap(usize).init(allocator),
            .rule_names = rule_names,
            .rule_hits = rule_hits,
            .upstream_names = upstream_names,
            .upstream_action_forward_counts = upstream_action_forward_counts,
            .upstream_action_index = std.StringHashMap(usize).init(allocator),
            .upstream_sources = .empty,
            .upstream_group_sources = .empty,
            .process_sampler = process_sampler,
        };
        errdefer {
            self.listener_index.deinit();
            self.upstream_action_index.deinit();
            self.upstream_sources.deinit(allocator);
            self.upstream_group_sources.deinit(allocator);
        }

        for (listeners, 0..) |listener, idx| {
            self.listeners[idx] = .{
                .name = listener.name,
                .protocol = ListenerProtocol.fromString(listener.protocol),
                .address = listener.address,
                .port = listener.port,
            };
            try self.listener_index.put(listener.name, idx);
        }

        for (rules, 0..) |rule, idx| {
            self.rule_names[idx] = rule.name;
        }

        for (upstreams, 0..) |upstream_cfg, idx| {
            const upstream_name = switch (upstream_cfg) {
                .server => |server| server.name,
                .group => |group| group.name,
            };
            self.upstream_names[idx] = upstream_name;
            try self.upstream_action_index.put(upstream_name, idx);
        }

        self.process_sampler.recordCpuSample();
        try self.process_sampler.start();
        return self;
    }

    pub fn deinit(self: *MetricsCollector) void {
        self.process_sampler.deinit();

        self.listener_index.deinit();
        self.upstream_action_index.deinit();
        self.upstream_sources.deinit(self.allocator);
        self.upstream_group_sources.deinit(self.allocator);
        self.allocator.free(self.upstream_action_forward_counts);
        self.allocator.free(self.upstream_names);
        self.allocator.free(self.rule_hits);
        self.allocator.free(self.rule_names);
        self.allocator.free(self.listeners);
        self.allocator.destroy(self);
    }

    pub fn attachCaches(
        self: *MetricsCollector,
        packet_cache: ?*cache_mod.PacketCache,
        response_cache: ?*cache_mod.ResponseCache,
    ) void {
        self.packet_cache = packet_cache;
        self.response_cache = response_cache;
    }

    /// Register a new counter lifetime; recreated runtimes must detach and attach even when ctx is reused.
    pub fn attachListenerRuntime(self: *MetricsCollector, listener_name: []const u8, ctx: *anyopaque, snapshot_fn: ListenerRuntimeSnapshotFn) void {
        self.listener_runtime_mutex.lockUncancelable(self.io);
        defer self.listener_runtime_mutex.unlock(self.io);
        const idx = self.listener_index.get(listener_name) orelse return;
        for (&self.listeners[idx].runtime_sources) |*slot| {
            if (slot.*) |*existing| {
                if (existing.ctx == ctx) {
                    existing.snapshot_fn = snapshot_fn;
                    self.listeners[idx].runtime_generation += 1;
                    return;
                }
            }
        }
        for (&self.listeners[idx].runtime_sources) |*slot| {
            if (slot.* == null) {
                slot.* = .{
                    .ctx = ctx,
                    .snapshot_fn = snapshot_fn,
                };
                self.listeners[idx].runtime_generation += 1;
                return;
            }
        }
    }

    pub fn detachListenerRuntime(self: *MetricsCollector, listener_name: []const u8, ctx: *anyopaque) void {
        self.listener_runtime_mutex.lockUncancelable(self.io);
        defer self.listener_runtime_mutex.unlock(self.io);
        const idx = self.listener_index.get(listener_name) orelse return;
        for (&self.listeners[idx].runtime_sources) |*slot| {
            if (slot.*) |source| {
                if (source.ctx == ctx) {
                    slot.* = null;
                    self.listeners[idx].runtime_generation += 1;
                }
            }
        }
    }

    pub fn attachUpstream(self: *MetricsCollector, ctx: *anyopaque, snapshot_fn: UpstreamSnapshotFn) !void {
        try self.upstream_sources.append(self.allocator, .{
            .ctx = ctx,
            .snapshot_fn = snapshot_fn,
        });
    }

    pub fn attachUpstreamGroup(self: *MetricsCollector, ctx: *anyopaque, snapshot_fn: UpstreamGroupSnapshotFn) !void {
        try self.upstream_group_sources.append(self.allocator, .{
            .ctx = ctx,
            .snapshot_fn = snapshot_fn,
        });
    }

    pub fn clearUpstreamSources(self: *MetricsCollector) void {
        self.upstream_sources.clearRetainingCapacity();
        self.upstream_group_sources.clearRetainingCapacity();
    }

    pub fn attachResourceSource(self: *MetricsCollector, ctx: *anyopaque, snapshot_fn: ResourceSnapshotFn) void {
        self.resource_source = .{
            .ctx = ctx,
            .snapshot_fn = snapshot_fn,
        };
    }

    pub fn detachResourceSource(self: *MetricsCollector) void {
        self.resource_source = null;
    }

    pub fn attachRefreshSource(self: *MetricsCollector, ctx: *anyopaque, snapshot_fn: RefreshSnapshotFn) void {
        self.refresh_source = .{
            .ctx = ctx,
            .snapshot_fn = snapshot_fn,
        };
    }

    pub fn detachRefreshSource(self: *MetricsCollector) void {
        self.refresh_source = null;
    }

    pub fn noteRequest(self: *MetricsCollector, listener_name: ?[]const u8, source_addr: ?dns_resolve.Address, qtype: u16) void {
        metrics_recording.noteRequest(self, listener_name, source_addr, qtype);
    }

    pub fn noteFinalResponse(self: *MetricsCollector, listener_name: ?[]const u8, rcode: u16) void {
        metrics_recording.noteFinalResponse(self, listener_name, rcode);
    }

    pub fn noteAction(self: *MetricsCollector, action: ActionKind) void {
        metrics_recording.noteAction(self, action);
    }

    pub fn noteForwardAction(self: *MetricsCollector, upstream_name: []const u8) void {
        metrics_recording.noteForwardAction(self, upstream_name);
    }

    pub fn noteRejectAction(self: *MetricsCollector, rcode: u8) void {
        metrics_recording.noteRejectAction(self, rcode);
    }

    pub fn noteRuleEvaluation(self: *MetricsCollector, phase: RulePhase) void {
        metrics_recording.noteRuleEvaluation(self, phase);
    }

    pub fn noteRuleMatched(self: *MetricsCollector, phase: RulePhase) void {
        metrics_recording.noteRuleMatched(self, phase);
    }

    pub fn noteRuleNoMatch(self: *MetricsCollector, phase: RulePhase) void {
        metrics_recording.noteRuleNoMatch(self, phase);
    }

    pub fn noteRuleHit(self: *MetricsCollector, rule_index: usize) void {
        metrics_recording.noteRuleHit(self, rule_index);
    }

    pub fn observeDomainSampled(self: *MetricsCollector, qname: []const u8) void {
        self.top_domains.observeSampled(self.io, qname);
    }

    pub fn observeDomain(self: *MetricsCollector, qname: []const u8) void {
        self.top_domains.observe(self.io, qname);
    }

    pub fn noteConnectionAccepted(self: *MetricsCollector, listener_name: []const u8) void {
        metrics_recording.noteConnectionAccepted(self, listener_name);
    }

    pub fn noteConnectionClosed(self: *MetricsCollector, listener_name: []const u8, reason: ListenerCloseReason) void {
        metrics_recording.noteConnectionClosed(self, listener_name, reason);
    }

    pub fn observeRequestDuration(self: *MetricsCollector, listener_name: ?[]const u8, duration_ns: u64) void {
        metrics_recording.observeRequestDuration(self, listener_name, duration_ns);
    }

    pub fn observeRequestSize(self: *MetricsCollector, size_bytes: usize) void {
        metrics_recording.observeRequestSize(self, size_bytes);
    }

    pub fn observeResponseSize(self: *MetricsCollector, size_bytes: usize) void {
        metrics_recording.observeResponseSize(self, size_bytes);
    }

    pub fn snapshot(self: *MetricsCollector, allocator: std.mem.Allocator) !MetricsSnapshot {
        return metrics_collector_snapshot.snapshot(self, allocator);
    }
};
