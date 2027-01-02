// observability/metrics_collector_snapshot.zig - MetricsCollector snapshot assembly.

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const builtin = @import("builtin");
const build_options = @import("build_options");
const platform = @import("../platform/mod.zig");
const logger = @import("logger.zig");
const metrics_atomic = @import("metrics_atomic.zig");
const buckets = @import("metrics_buckets.zig");
const listener_runtime = @import("metrics_runtime_snapshot.zig");
const snapshots = @import("metrics_snapshots.zig");

const compat_time = platform.compat.time;
const loadAtomicArray = metrics_atomic.loadAtomicArray;

const DURATION_BUCKET_COUNT = buckets.DURATION_BUCKET_COUNT;
const SIZE_BUCKET_COUNT = buckets.SIZE_BUCKET_COUNT;
const PROTOCOL_BUCKET_COUNT = buckets.PROTOCOL_BUCKET_COUNT;
const FAMILY_BUCKET_COUNT = buckets.FAMILY_BUCKET_COUNT;
const QTYPE_BUCKET_COUNT = buckets.QTYPE_BUCKET_COUNT;
const RCODE_BUCKET_COUNT = buckets.RCODE_BUCKET_COUNT;
const LISTENER_CLOSE_REASON_BUCKET_COUNT = buckets.LISTENER_CLOSE_REASON_BUCKET_COUNT;

pub fn snapshot(self: anytype, allocator: std.mem.Allocator) !snapshots.MetricsSnapshot {
    const listeners = try snapshotListeners(self, allocator);
    errdefer allocator.free(listeners);

    const upstreams, const upstream_groups, const resources, const refresh, const cache_stats = blk: {
        self.sources_mutex.lockUncancelable(self.io);
        defer self.sources_mutex.unlock(self.io);

        const upstreams_out = try snapshotUpstreamsLocked(self, allocator);
        errdefer allocator.free(upstreams_out);

        const upstream_groups_out = try snapshotUpstreamGroupsLocked(self, allocator);
        errdefer snapshots.freeUpstreamGroups(allocator, upstream_groups_out);

        const resources_out = if (self.resource_source) |source|
            try source.snapshot_fn(source.ctx, allocator)
        else
            try allocator.alloc(snapshots.ResourceSnapshot, 0);
        errdefer allocator.free(resources_out);

        const refresh_out = if (self.refresh_source) |source| source.snapshot_fn(source.ctx) else null;
        const cache_out = if (self.cache) |cache| cache.stats() else null;
        break :blk .{ upstreams_out, upstream_groups_out, resources_out, refresh_out, cache_out };
    };
    errdefer allocator.free(upstreams);
    errdefer snapshots.freeUpstreamGroups(allocator, upstream_groups);
    errdefer allocator.free(resources);

    const rule_hits = try snapshotRuleHits(self, allocator);
    errdefer allocator.free(rule_hits);

    const forward_by_upstream = try snapshotForwardByUpstream(self, allocator);
    errdefer allocator.free(forward_by_upstream);

    const top_domains = try self.top_domains.snapshot(allocator, self.io);
    errdefer snapshots.freeOwnedTopDomains(allocator, top_domains);

    const uptime_ns = logger.elapsedSinceNs(compat_time.monotonicNs(), self.started_monotonic_ns);
    const zig_version = builtin.zig_version;

    return .{
        .server = .{
            .instance_id = self.instance_id,
            .version = build_options.version,
            .os = @tagName(builtin.os.tag),
            .arch = @tagName(builtin.cpu.arch),
            .zig_version_major = zig_version.major,
            .zig_version_minor = zig_version.minor,
            .zig_version_patch = zig_version.patch,
            .uptime_seconds = uptime_ns / std.time.ns_per_s,
        },
        .process = self.process_sampler.snapshot(),
        .management_wait = self.management_wait.snapshot(),
        .logger = snapshotLogger(),
        .dns = .{
            .requests_total = self.requests_total.load(.monotonic),
            .responses_total = self.responses_total.load(.monotonic),
            .requests_by_protocol = loadAtomicArray(PROTOCOL_BUCKET_COUNT, &self.requests_by_protocol),
            .requests_by_family = loadAtomicArray(FAMILY_BUCKET_COUNT, &self.requests_by_family),
            .requests_by_qtype = loadAtomicArray(QTYPE_BUCKET_COUNT, &self.requests_by_qtype),
            .responses_by_rcode = loadAtomicArray(RCODE_BUCKET_COUNT, &self.responses_by_rcode),
            .request_duration = snapshotDurationHistogram(&self.request_duration_counts, &self.request_duration_sum_ns),
            .request_size = snapshotSizeHistogram(&self.request_size_counts, &self.request_size_sum_bytes),
            .response_size = snapshotSizeHistogram(&self.response_size_counts, &self.response_size_sum_bytes),
        },
        .listeners = listeners,
        .upstreams = upstreams,
        .upstream_groups = upstream_groups,
        .resources = resources,
        .refresh = refresh,
        .rules = .{
            .evaluations_request = self.evaluations_request_total.load(.monotonic),
            .evaluations_response = self.evaluations_response_total.load(.monotonic),
            .matched_request = self.matched_request_total.load(.monotonic),
            .matched_response = self.matched_response_total.load(.monotonic),
            .no_match_request = self.no_match_request_total.load(.monotonic),
            .no_match_response = self.no_match_response_total.load(.monotonic),
            .hits = rule_hits,
        },
        .actions = .{
            .forward = self.action_forward_total.load(.monotonic),
            .forward_by_upstream = forward_by_upstream,
            .reject = self.action_reject_total.load(.monotonic),
            .reject_by_rcode = loadAtomicArray(RCODE_BUCKET_COUNT, &self.action_reject_by_rcode),
            .drop = self.action_drop_total.load(.monotonic),
            .reply = self.action_reply_total.load(.monotonic),
            .modify = self.action_modify_total.load(.monotonic),
            .continue_count = self.action_continue_total.load(.monotonic),
        },
        .cache = cache_stats,
        .top_domains = top_domains,
    };
}

fn snapshotLogger() snapshots.LoggerSnapshot {
    const stats = logger.snapshotStats();
    return .{
        .enabled = stats.enabled,
        .queue_capacity = stats.queue_capacity,
        .queue_depth = stats.queue_depth,
        .queue_high_water = stats.queue_high_water,
        .queue_slot_bytes = stats.queue_slot_bytes,
        .queue_bytes = stats.queue_bytes,
        .dropped_debug_total = stats.dropped_debug_total,
        .dropped_info_total = stats.dropped_info_total,
        .dropped_warn_total = stats.dropped_warn_total,
        .dropped_error_total = stats.dropped_error_total,
        .slow_sink_total = stats.slow_sink_total,
        .sink_write_error_total = stats.sink_write_error_total,
    };
}

fn snapshotListeners(self: anytype, allocator: std.mem.Allocator) ![]snapshots.ListenerSnapshot {
    const listeners = try allocator.alloc(snapshots.ListenerSnapshot, self.listeners.len);
    for (self.listeners, 0..) |*listener, idx| {
        listeners[idx] = .{
            .name = listener.name,
            .protocol = listener.protocol.asString(),
            .address = listener.address,
            .port = listener.port,
            .requests = listener.requests_total.load(.monotonic),
            .responses = listener.responses_total.load(.monotonic),
            .requests_by_family = loadAtomicArray(FAMILY_BUCKET_COUNT, &listener.requests_by_family),
            .requests_by_qtype = loadAtomicArray(QTYPE_BUCKET_COUNT, &listener.requests_by_qtype),
            .responses_by_rcode = loadAtomicArray(RCODE_BUCKET_COUNT, &listener.responses_by_rcode),
            .request_duration = snapshotDurationHistogram(&listener.request_duration_counts, &listener.request_duration_sum_ns),
            .runtime = null,
            .connections_active = listener.connections_active.load(.monotonic),
            .connections_total = listener.connections_total.load(.monotonic),
            .connections_peak = listener.connections_peak.load(.monotonic),
            .close_reasons = loadAtomicArray(LISTENER_CLOSE_REASON_BUCKET_COUNT, &listener.close_reason_counts),
        };
    }

    self.listener_runtime_mutex.lockUncancelable(self.io);
    defer self.listener_runtime_mutex.unlock(self.io);
    for (self.listeners, 0..) |*listener, idx| {
        listeners[idx].runtime_generation = listener.runtime_generation;
        for (listener.runtime_sources) |source_opt| {
            const source = source_opt orelse continue;
            const runtime_part = source.snapshot_fn(source.ctx);
            listeners[idx].runtime = if (listeners[idx].runtime) |existing|
                listener_runtime.mergeListenerRuntimeSnapshot(existing, runtime_part)
            else
                runtime_part;
        }
    }
    return listeners;
}

fn snapshotUpstreamsLocked(self: anytype, allocator: std.mem.Allocator) ![]snapshots.UpstreamSnapshot {
    const result = try allocator.alloc(snapshots.UpstreamSnapshot, self.upstream_sources.items.len);
    for (self.upstream_sources.items, 0..) |source, idx| {
        result[idx] = source.snapshot_fn(source.ctx);
    }
    return result;
}

fn snapshotUpstreamGroupsLocked(self: anytype, allocator: std.mem.Allocator) ![]snapshots.UpstreamGroupSnapshot {
    const result = try allocator.alloc(snapshots.UpstreamGroupSnapshot, self.upstream_group_sources.items.len);
    errdefer allocator.free(result);

    var produced: usize = 0;
    errdefer {
        var idx: usize = 0;
        while (idx < produced) : (idx += 1) {
            allocator.free(result[idx].members);
        }
    }

    for (self.upstream_group_sources.items, 0..) |source, idx| {
        result[idx] = try source.snapshot_fn(source.ctx, allocator);
        produced += 1;
    }
    return result;
}

fn snapshotRuleHits(self: anytype, allocator: std.mem.Allocator) ![]snapshots.RuleHitSnapshot {
    const rule_hits = try allocator.alloc(snapshots.RuleHitSnapshot, self.rule_names.len);
    for (self.rule_names, 0..) |rule_name, idx| {
        rule_hits[idx] = .{
            .index = idx,
            .name = rule_name,
            .hits = self.rule_hits[idx].load(.monotonic),
        };
    }
    return rule_hits;
}

fn snapshotForwardByUpstream(self: anytype, allocator: std.mem.Allocator) ![]snapshots.NamedCounterSnapshot {
    const forward_by_upstream = try allocator.alloc(snapshots.NamedCounterSnapshot, self.upstream_names.len);
    for (self.upstream_names, 0..) |upstream_name, idx| {
        forward_by_upstream[idx] = .{
            .name = upstream_name,
            .total = self.upstream_action_forward_counts[idx].load(.monotonic),
        };
    }
    return forward_by_upstream;
}

fn sumBuckets(counts: []const u64) u64 {
    var total: u64 = 0;
    for (counts) |c| total += c;
    return total;
}

fn snapshotDurationHistogram(
    counts: *const [DURATION_BUCKET_COUNT]compat_atomic.Value(u64),
    sum_ns: *const compat_atomic.Value(u64),
) buckets.DurationHistogramSnapshot {
    const loaded = loadAtomicArray(DURATION_BUCKET_COUNT, counts);
    return .{
        .counts = loaded,
        .sum_ns = sum_ns.load(.monotonic),
        .count = sumBuckets(&loaded),
    };
}

fn snapshotSizeHistogram(
    counts: *const [SIZE_BUCKET_COUNT]compat_atomic.Value(u64),
    sum_bytes: *const compat_atomic.Value(u64),
) buckets.SizeHistogramSnapshot {
    const loaded = loadAtomicArray(SIZE_BUCKET_COUNT, counts);
    return .{
        .counts = loaded,
        .sum_bytes = sum_bytes.load(.monotonic),
        .count = sumBuckets(&loaded),
    };
}
