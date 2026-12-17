// Regression tests for Prometheus family contiguity, RFC 8259 JSON escaping, and dynamic collector capacity.

const std = @import("std");
const wizdns = @import("wizdns");
const ti = wizdns.internals;

const metrics = wizdns.observability.metrics;
const metrics_format = ti.observability.metrics_format;
const metrics_format_json = ti.observability.metrics_format_json;
const config_types = wizdns.config.types;

const BufferWriter = struct {
    allocator: std.mem.Allocator,
    list: std.ArrayList(u8) = .empty,

    fn deinit(self: *BufferWriter) void {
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

fn canonicalFamilyName(sample_metric_name: []const u8) []const u8 {
    for ([_][]const u8{ "_bucket", "_sum", "_count" }) |suffix| {
        if (std.mem.endsWith(u8, sample_metric_name, suffix)) {
            return sample_metric_name[0 .. sample_metric_name.len - suffix.len];
        }
    }
    return sample_metric_name;
}

fn expectContiguousPrometheusFamilies(allocator: std.mem.Allocator, text: []const u8) !void {
    var closed_families = std.StringHashMap(void).init(allocator);
    defer closed_families.deinit();

    var current_family: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "# HELP ") or std.mem.startsWith(u8, line, "# TYPE ")) {
            const rest = line[7..];
            const end = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
            const family = rest[0..end];
            if (current_family) |cur| {
                if (!std.mem.eql(u8, cur, family)) {
                    try closed_families.put(cur, {});
                    try std.testing.expect(!closed_families.contains(family));
                    current_family = family;
                }
            } else {
                current_family = family;
            }
            continue;
        }
        if (line[0] == '#') continue;

        const name_end = std.mem.indexOfAny(u8, line, "{ ") orelse line.len;
        const family = canonicalFamilyName(line[0..name_end]);
        if (current_family) |cur| {
            if (!std.mem.eql(u8, cur, family)) {
                try closed_families.put(cur, {});
                try std.testing.expect(!closed_families.contains(family));
                current_family = family;
            }
        } else {
            current_family = family;
        }
    }
}

test "observability: multi-instance Prometheus scrape keeps every metric family contiguous" {
    const allocator = std.testing.allocator;

    var listeners = try allocator.alloc(metrics.ListenerSnapshot, 2);
    listeners[0] = .{
        .name = "udp-1",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 5353,
        .requests = 5,
        .responses = 5,
        .request_duration = .{ .counts = .{ 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .sum_ns = 10_000_000, .count = 5 },
        .runtime = .{ .active_units = 2, .wait = .{ .calls = 4, .backend_calls = .{ 0, 4, 0, 0, 0, 0 } } },
    };
    listeners[1] = .{
        .name = "tcp-2",
        .protocol = "tcp",
        .address = "127.0.0.1",
        .port = 5354,
        .requests = 7,
        .responses = 7,
        .request_duration = .{ .counts = .{ 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .sum_ns = 20_000_000, .count = 7 },
        .runtime = .{ .active_units = 3, .wait = .{ .calls = 8, .backend_calls = .{ 0, 0, 0, 0, 8, 0 } } },
    };

    var upstreams = try allocator.alloc(metrics.UpstreamSnapshot, 2);
    upstreams[0] = .{
        .name = "up-1",
        .protocol = "udp",
        .requests_total = 10,
        .request_duration = .{ .counts = .{ 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .sum_ns = 5_000_000, .count = 3 },
        .runtime_wait = .{ .calls = 3, .backend_calls = .{ 0, 3, 0, 0, 0, 0 } },
    };
    upstreams[1] = .{
        .name = "up-2",
        .protocol = "doh2",
        .requests_total = 20,
        .request_duration = .{ .counts = .{ 0, 4, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .sum_ns = 15_000_000, .count = 5 },
        .runtime_wait = .{ .calls = 6, .backend_calls = .{ 0, 0, 0, 0, 6, 0 } },
    };

    var groups = try allocator.alloc(metrics.UpstreamGroupSnapshot, 2);
    groups[0] = .{
        .name = "race-a",
        .strategy = "race",
        .requests_total = 4,
        .race_submitted_total = 8,
        .members = try allocator.alloc(metrics.UpstreamGroupMemberSnapshot, 1),
    };
    groups[0].members[0] = .{ .name = "up-1", .selected_total = 4 };
    groups[1] = .{
        .name = "race-b",
        .strategy = "race",
        .requests_total = 6,
        .race_submitted_total = 12,
        .members = try allocator.alloc(metrics.UpstreamGroupMemberSnapshot, 1),
    };
    groups[1].members[0] = .{ .name = "up-2", .selected_total = 6 };

    var resources = try allocator.alloc(metrics.ResourceSnapshot, 2);
    resources[0] = .{
        .name = "res-1",
        .resource_type = "domain_set",
        .format = "domain_list",
        .status = "ready",
        .entries = 10,
        .snapshot_bytes = 256,
        .build_peak_bytes = 512,
        .reload_overlap_bytes = 256,
        .last_update_timestamp = 0,
        .updates_ok = 1,
        .updates_error = 0,
        .pending_remote_refresh = false,
    };
    resources[1] = .{
        .name = "res-2",
        .resource_type = "addr_set",
        .format = "addr_list",
        .status = "ready",
        .entries = 20,
        .snapshot_bytes = 512,
        .build_peak_bytes = 1024,
        .reload_overlap_bytes = 512,
        .last_update_timestamp = 0,
        .updates_ok = 2,
        .updates_error = 1,
        .pending_remote_refresh = true,
    };

    var snapshot = metrics.MetricsSnapshot{
        .server = .{
            .version = "0.1.0",
            .os = "linux",
            .arch = "x86_64",
            .zig_version_major = 0,
            .zig_version_minor = 17,
            .zig_version_patch = 1,
            .uptime_seconds = 60,
        },
        .process = .{ .available = true },
        .dns = .{
            .requests_total = 12,
            .responses_total = 12,
            .requests_by_protocol = @splat(0),
            .requests_by_family = @splat(0),
            .requests_by_qtype = @splat(0),
            .responses_by_rcode = @splat(0),
            .request_duration = .{},
            .request_size = .{},
            .response_size = .{},
        },
        .listeners = listeners,
        .upstreams = upstreams,
        .upstream_groups = groups,
        .resources = resources,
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
            .forward = 0,
            .forward_by_upstream = try allocator.alloc(metrics.NamedCounterSnapshot, 0),
            .reject = 0,
            .reject_by_rcode = @splat(0),
            .drop = 0,
            .reply = 0,
            .modify = 0,
            .continue_count = 0,
        },
        .top_domains = &.{},
    };
    defer snapshot.deinit(allocator);

    var prom = BufferWriter{ .allocator = allocator };
    defer prom.deinit();
    try metrics_format.formatPrometheus(snapshot, &prom);

    try expectContiguousPrometheusFamilies(allocator, prom.list.items);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "# TYPE wizdns_listener_request_duration_seconds histogram\n") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "# TYPE wizdns_upstream_request_duration_seconds histogram\n") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "# TYPE wizdns_upstream_lane_queue_wait_seconds histogram\n") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "# TYPE wizdns_upstream_lane_completion_latency_seconds histogram\n") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_requests_by_family_total{") != null);
    try std.testing.expect(std.mem.find(u8, prom.list.items, "wizdns_listener_requests_by_qtype_total{") != null);
}

test "observability: /stats JSON escapes invalid UTF-8 QNAMEs and includes refresh and action breakdowns" {
    const allocator = std.testing.allocator;

    const top_domains = try allocator.alloc(metrics.TopDomainEntry, 1);
    top_domains[0] = .{
        .rank = 1,
        .domain = try allocator.dupe(u8, "\xff\xfe\x80\x08\x0c.example"),
        .queries = 7,
    };

    const forward_by_upstream = try allocator.alloc(metrics.NamedCounterSnapshot, 1);
    forward_by_upstream[0] = .{ .name = "up-a", .total = 9 };

    var snapshot = metrics.MetricsSnapshot{
        .server = .{
            .version = "0.1.0",
            .os = "linux",
            .arch = "x86_64",
            .zig_version_major = 0,
            .zig_version_minor = 17,
            .zig_version_patch = 1,
            .uptime_seconds = 10,
        },
        .process = .{},
        .dns = .{
            .requests_total = 7,
            .responses_total = 7,
            .requests_by_protocol = @splat(0),
            .requests_by_family = @splat(0),
            .requests_by_qtype = @splat(0),
            .responses_by_rcode = @splat(0),
            .request_duration = .{},
            .request_size = .{},
            .response_size = .{},
        },
        .listeners = try allocator.alloc(metrics.ListenerSnapshot, 0),
        .upstreams = try allocator.alloc(metrics.UpstreamSnapshot, 0),
        .upstream_groups = try allocator.alloc(metrics.UpstreamGroupSnapshot, 0),
        .resources = try allocator.alloc(metrics.ResourceSnapshot, 0),
        .refresh = .{
            .queue_depth = 1,
            .active = 2,
            .queue_total = 3,
            .processed_total = 4,
            .rejected_total = 5,
            .coalesced_total = 6,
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
            .forward = 9,
            .forward_by_upstream = forward_by_upstream,
            .reject = 2,
            .reject_by_rcode = .{ 0, 2, 0, 0, 0, 0 },
            .drop = 0,
            .reply = 0,
            .modify = 0,
            .continue_count = 0,
        },
        .top_domains = top_domains,
    };
    defer snapshot.deinit(allocator);

    var json = BufferWriter{ .allocator = allocator };
    defer json.deinit();
    try metrics_format_json.formatJson(snapshot, &json);

    try std.testing.expect(std.unicode.utf8ValidateSlice(json.list.items));
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json.list.items, .{});
    defer parsed.deinit();

    const refresh = parsed.value.object.get("refresh").?.object;
    try std.testing.expectEqual(@as(i64, 4), refresh.get("processed_total").?.integer);
    const actions = parsed.value.object.get("actions").?.object;
    try std.testing.expectEqual(@as(i64, 9), actions.get("forward_by_upstream").?.object.get("up-a").?.integer);
    try std.testing.expectEqual(@as(i64, 2), actions.get("reject_by_rcode").?.object.get("NXDOMAIN").?.integer);
}

test "observability: collector supports more than 256 rules and deduplicates listener runtime attach" {
    const allocator = std.testing.allocator;
    const listeners = [_]config_types.Listener{.{
        .name = "udp-main",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 53,
    }};
    var rules: [300]config_types.Rule = undefined;
    for (&rules) |*r| r.* = .{ .name = "rule-x" };

    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &listeners, &rules, &.{});
    defer collector.deinit();

    collector.noteRuleHit(299);

    const SnapshotFn = struct {
        fn get(ctx: *anyopaque) metrics.ListenerRuntimeSnapshot {
            const units: *usize = @ptrCast(@alignCast(ctx));
            return .{ .active_units = units.* };
        }
    };
    var active: usize = 5;
    collector.attachListenerRuntime("udp-main", &active, SnapshotFn.get);
    collector.attachListenerRuntime("udp-main", &active, SnapshotFn.get);

    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 300), snapshot.rules.hits.len);
    try std.testing.expectEqual(@as(u64, 1), snapshot.rules.hits[299].hits);
    try std.testing.expectEqual(@as(usize, 5), snapshot.listeners[0].runtime.?.active_units);
}
