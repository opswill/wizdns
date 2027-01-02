// Observability metrics collector tests.

const std = @import("std");
const wizdns = @import("wizdns");

const metrics = wizdns.observability.metrics;
const config_types = wizdns.config.types;
const dns_resolve = wizdns.platform.compat.dns_resolve;

fn initCollectorWithAllocationFailures(allocator: std.mem.Allocator) !void {
    const listeners = [_]config_types.Listener{.{
        .name = "udp-main",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 53,
        .tls = null,
    }};
    const rules = [_]config_types.Rule{.{ .name = "route" }};
    const upstreams = [_]config_types.Upstream{.{ .server = .{
        .name = "resolver",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 5353,
    } }};
    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &listeners, &rules, &upstreams);
    defer collector.deinit();
    try std.testing.expectEqual(@as(usize, 0), collector.listener_index.get("udp-main").?);
    try std.testing.expectEqual(@as(usize, 0), collector.upstream_action_index.get("resolver").?);
}

test "observability.metrics: initialization allocation failures release resources once" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initCollectorWithAllocationFailures, .{});
}

test "observability.metrics: process sampler records samples and reset clears history" {
    const collector = try metrics.MetricsCollector.init(std.testing.io, std.testing.allocator, &.{}, &.{}, &.{});
    defer collector.deinit();
    try std.testing.expectEqual(@as(usize, 1), collector.process_sampler.cpu_samples_len);
    collector.process_sampler.recordCpuSample();
    try std.testing.expectEqual(@as(usize, 2), collector.process_sampler.cpu_samples_len);
    collector.process_sampler.reset();
    try std.testing.expectEqual(@as(usize, 0), collector.process_sampler.cpu_samples_len);
    collector.process_sampler.reset();
}

test "observability.metrics: top domain tracker keeps strongest candidates" {
    const allocator = std.testing.allocator;
    const listeners = [_]config_types.Listener{};
    const rules = [_]config_types.Rule{};
    const upstreams = [_]config_types.Upstream{};

    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &listeners, &rules, &upstreams);
    defer collector.deinit();

    var count: usize = 0;
    while (count < 40) : (count += 1) collector.observeDomain("alpha.example");
    count = 0;
    while (count < 12) : (count += 1) collector.observeDomain("beta.example");
    count = 0;
    while (count < 3) : (count += 1) collector.observeDomain("gamma.example");

    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);

    try std.testing.expect(snapshot.top_domains.len >= 2);
    try std.testing.expectEqualStrings("alpha.example", snapshot.top_domains[0].domain);
    try std.testing.expect(snapshot.top_domains[0].queries >= snapshot.top_domains[1].queries);
}

test "observability.metrics: top domains canonicalize DNS name spelling" {
    const allocator = std.testing.allocator;
    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &.{}, &.{}, &.{});
    defer collector.deinit();

    collector.observeDomain("Example.COM");
    collector.observeDomain("example.com.");

    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), snapshot.top_domains.len);
    try std.testing.expectEqualStrings("example.com", snapshot.top_domains[0].domain);
    try std.testing.expectEqual(@as(u64, 2), snapshot.top_domains[0].queries);
}

test "observability.metrics: sampled top domains do not alias periodic query order" {
    const allocator = std.testing.allocator;
    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &.{}, &.{}, &.{});
    defer collector.deinit();

    const domains = [_][]const u8{
        "sampled-0.example",
        "sampled-1.example",
        "sampled-2.example",
        "sampled-3.example",
        "sampled-4.example",
        "sampled-5.example",
        "sampled-6.example",
        "sampled-7.example",
    };
    for (0..1024) |idx| collector.observeDomainSampled(domains[idx % domains.len]);
    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);

    try std.testing.expectEqual(domains.len, snapshot.top_domains.len);
}

test "observability.metrics: top domain estimates exceed 32-bit request counts" {
    const allocator = std.testing.allocator;
    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &.{}, &.{}, &.{});
    defer collector.deinit();

    const previous: u64 = std.math.maxInt(u32);
    collector.top_domains.sample_counter.store(previous, .monotonic);
    collector.top_domains.decayed_observed_total = previous;
    for (&collector.top_domains.sketch) |*row| @memset(row, previous);
    collector.observeDomain("long-running.example");

    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);

    try std.testing.expectEqual(previous + 1, snapshot.top_domains[0].queries);
}

test "observability.metrics: listener close reason mapping" {
    try std.testing.expectEqual(metrics.ListenerCloseReason.timeout, metrics.ListenerCloseReason.fromStreamReason(.timeout));
    try std.testing.expectEqual(metrics.ListenerCloseReason.queue_full, metrics.ListenerCloseReason.fromStreamReason(.queue_full));
    try std.testing.expectEqual(metrics.ListenerCloseReason.completed, metrics.ListenerCloseReason.fromStreamReason(.completed));
}

test "observability.metrics: listener buckets snapshot per listener" {
    const allocator = std.testing.allocator;
    const listeners = [_]config_types.Listener{.{
        .name = "udp-main",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 53,
        .tls = null,
    }};
    const rules = [_]config_types.Rule{};
    const upstreams = [_]config_types.Upstream{};

    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &listeners, &rules, &upstreams);
    defer collector.deinit();

    const source = try dns_resolve.parseIpLiteral("127.0.0.1", 0);
    collector.noteRequest("udp-main", source, 1);
    collector.observeRequestSize(64);
    collector.observeResponseSize(128);
    collector.noteFinalResponse("udp-main", 3);
    collector.noteFinalResponse("udp-main", 16);

    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), snapshot.listeners.len);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].requests_by_family[@backingInt(metrics.AddressFamily.ipv4)]);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].requests_by_qtype[@backingInt(metrics.QtypeBucket.A)]);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].responses_by_rcode[@backingInt(metrics.RcodeBucket.NXDOMAIN)]);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].responses_by_rcode[@backingInt(metrics.RcodeBucket.OTHER)]);
    try std.testing.expectEqual(@as(u64, 1), snapshot.dns.request_size.count);
    try std.testing.expectEqual(@as(u64, 1), snapshot.dns.response_size.count);
}

test "observability.metrics: listener snapshot merges both DoH runtimes" {
    const allocator = std.testing.allocator;
    const listeners = [_]config_types.Listener{.{
        .name = "doh-main",
        .protocol = "doh",
        .address = "127.0.0.1",
        .port = 443,
    }};
    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &listeners, &.{}, &.{});
    defer collector.deinit();

    const Snapshot = struct {
        fn get(ctx: *anyopaque) metrics.ListenerRuntimeSnapshot {
            const active_units: *usize = @ptrCast(@alignCast(ctx));
            return .{ .active_units = active_units.* };
        }
    };
    var stream_active: usize = 2;
    var h3_active: usize = 3;
    collector.attachListenerRuntime("doh-main", &stream_active, Snapshot.get);
    collector.attachListenerRuntime("doh-main", &h3_active, Snapshot.get);

    var snapshot = try collector.snapshot(allocator);
    try std.testing.expectEqual(@as(u64, 2), snapshot.listeners[0].runtime_generation);
    const instance_id = snapshot.server.instance_id;
    try std.testing.expectEqual(@as(usize, 5), snapshot.listeners[0].runtime.?.active_units);
    snapshot.deinit(allocator);

    collector.detachListenerRuntime("doh-main", &stream_active);
    snapshot = try collector.snapshot(allocator);
    try std.testing.expectEqual(instance_id, snapshot.server.instance_id);
    try std.testing.expectEqual(@as(u64, 3), snapshot.listeners[0].runtime_generation);
    try std.testing.expectEqual(@as(usize, 3), snapshot.listeners[0].runtime.?.active_units);
    snapshot.deinit(allocator);

    collector.detachListenerRuntime("doh-main", &h3_active);
    snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expect(snapshot.listeners[0].runtime == null);
    try std.testing.expectEqual(@as(u64, 4), snapshot.listeners[0].runtime_generation);

    // Reusing the same source address still starts a new observation interval.
    collector.detachListenerRuntime("doh-main", &h3_active);
    collector.attachListenerRuntime("doh-main", &h3_active, Snapshot.get);
    var replaced = try collector.snapshot(allocator);
    defer replaced.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 5), replaced.listeners[0].runtime_generation);
}

test "observability.metrics: upstream group snapshot rollback stays balanced on error" {
    const allocator = std.testing.allocator;
    const listeners = [_]config_types.Listener{};
    const rules = [_]config_types.Rule{};
    const upstreams = [_]config_types.Upstream{};

    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &listeners, &rules, &upstreams);
    defer collector.deinit();

    const GoodCtx = struct {};
    const BadCtx = struct {};

    const good_ctx = GoodCtx{};
    const bad_ctx = BadCtx{};

    const goodSnapshot = struct {
        fn f(_: *anyopaque, alloc: std.mem.Allocator) !metrics.UpstreamGroupSnapshot {
            const members = try alloc.alloc(metrics.UpstreamGroupMemberSnapshot, 1);
            members[0] = .{ .name = "member-a", .selected_total = 1 };
            return .{
                .name = "group-a",
                .strategy = "round_robin",
                .requests_total = 1,
                .members = members,
            };
        }
    }.f;

    const badSnapshot = struct {
        fn f(_: *anyopaque, _: std.mem.Allocator) !metrics.UpstreamGroupSnapshot {
            return error.TestInjectedFailure;
        }
    }.f;

    try collector.attachUpstreamGroup(@ptrCast(@constCast(&good_ctx)), goodSnapshot);
    try collector.attachUpstreamGroup(@ptrCast(@constCast(&bad_ctx)), badSnapshot);

    try std.testing.expectError(error.TestInjectedFailure, collector.snapshot(allocator));
}

test "metrics collector identity changes across recreation" {
    const first = try metrics.MetricsCollector.init(std.testing.io, std.testing.allocator, &.{}, &.{}, &.{});
    const first_id = first.instance_id;
    first.deinit();
    const second = try metrics.MetricsCollector.init(std.testing.io, std.testing.allocator, &.{}, &.{}, &.{});
    defer second.deinit();
    try std.testing.expect(!std.mem.eql(u8, &first_id, &second.instance_id));
}

test "observability.metrics: top domains retain long escaped labels" {
    const a = std.testing.allocator;
    const collector = try metrics.MetricsCollector.init(std.testing.io, a, &.{}, &.{}, &.{});
    defer collector.deinit();
    var buf: [1024]u8 = undefined;
    var len: usize = 0;
    for (0..2) |_| {
        for (0..63) |_| {
            buf[len..][0..4].* = "\\255".*;
            len += 4;
        }
        buf[len] = '.';
        len += 1;
    }
    collector.observeDomain(buf[0..len]);
    var snapshot = try collector.snapshot(a);
    defer snapshot.deinit(a);
    try std.testing.expectEqual(1, snapshot.top_domains.len);
    try std.testing.expectEqualStrings(buf[0 .. len - 1], snapshot.top_domains[0].domain);
}

test "observability.metrics: top domains decay periodically so stale entries do not stay pinned" {
    const a = std.testing.allocator;
    const collector = try metrics.MetricsCollector.init(std.testing.io, a, &.{}, &.{}, &.{});
    defer collector.deinit();

    // Seed an entry with count 1 and another with count 4, then advance right up to decay.
    collector.observeDomain("stale-once.example");
    for (0..4) |_| collector.observeDomain("hot-before.example");
    collector.top_domains.updates_since_decay = metrics.TOP_DOMAIN_DECAY_UPDATES - 1;
    collector.observeDomain("fresh.example");

    var snapshot = try collector.snapshot(a);
    defer snapshot.deinit(a);
    // Count-1 entry decayed to 0 and was evicted; count-4 entry decayed to 2.
    var saw_stale = false;
    var hot_queries: ?u64 = null;
    var fresh_queries: ?u64 = null;
    for (snapshot.top_domains) |entry| {
        if (std.mem.eql(u8, entry.domain, "stale-once.example")) saw_stale = true;
        if (std.mem.eql(u8, entry.domain, "hot-before.example")) hot_queries = entry.queries;
        if (std.mem.eql(u8, entry.domain, "fresh.example")) fresh_queries = entry.queries;
    }
    try std.testing.expect(!saw_stale);
    try std.testing.expectEqual(@as(?u64, 2), hot_queries);
    try std.testing.expectEqual(@as(?u64, 1), fresh_queries);
}

test "observability.metrics: listener index fast path matches named recording" {
    const a = std.testing.allocator;
    const listeners = [_]config_types.Listener{.{
        .name = "udp-fast",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 5353,
    }};
    const collector = try metrics.MetricsCollector.init(std.testing.io, a, &listeners, &.{}, &.{});
    defer collector.deinit();

    const idx = collector.resolveListenerIndex("udp-fast");
    try std.testing.expectEqual(@as(?usize, 0), idx);
    collector.noteRequestByIndex(idx, null, 1);
    collector.observeRequestDurationByIndex(idx, 2 * std.time.ns_per_ms);
    collector.noteFinalResponseByIndex(idx, 0);

    var snapshot = try collector.snapshot(a);
    defer snapshot.deinit(a);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].requests);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].responses);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].request_duration.count);
}
