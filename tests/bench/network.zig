// Warm local listener and upstream experiments share one workload and validation path.
const bench = @import("main.zig");
const std = @import("std");
const ports = @import("../support/core/port_reservation.zig");
const process = @import("../support/core/process_runner.zig");
const tls = @import("../support/tls/fixtures.zig");
const tmpdir = @import("../support/core/tmpdir.zig");
const fixtures = @import("../support/scenario_fixtures.zig");
const runtime = @import("../cases/support/dns_client_runtime.zig");
const plan = @import("plan.zig");
const Target = plan.Target;
const Protocol = plan.Protocol;
const Scenario = plan.Scenario;
const proxy = @import("proxy.zig");
const client = @import("client.zig");
const Worker = client.Worker;
const cpu = @import("wizdns").platform.compat.process;
fn stats(port: u16) !std.json.Parsed(std.json.Value) {
    var response = try fixtures.httpGet(port, "/stats", 5000, std.testing.allocator);
    defer response.deinit(std.testing.allocator);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
    errdefer parsed.deinit();
    const server = parsed.value.object.get("server").?.object;
    const peak = server.get("memory_peak_rss_mb").?.float;
    try std.testing.expect(peak > 0);
    try std.testing.expect(peak >= server.get("memory_rss_mb").?.float);
    return parsed;
}

fn protocolName(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .doh1, .doh2, .doh3 => "doh",
        else => @tagName(protocol),
    };
}

fn alpn(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .doh1 => "http/1.1",
        .doh2 => "h2",
        .doh3 => "h3",
        else => @tagName(protocol),
    };
}

fn listenerTls(protocol: Protocol) ![]u8 {
    const a = std.testing.allocator;
    if (protocol == .udp or protocol == .tcp) return a.dupe(u8, "");
    return a.print(",\"tls\":{{\"cert_file\":\"server.crt\",\"key_file\":\"server.key\",\"alpn_protocols\":[\"{s}\"]}}", .{alpn(protocol)});
}

// A second process gives every upstream transport the same static A answer.
// Its listener counters independently verify the measured forwarding count.
const Peer = struct {
    child: std.process.Child,
    port: u16,
    metrics_port: u16,

    fn start(tmp: *tmpdir.Tmp, target: Target) !Peer {
        const a = std.testing.allocator;
        const protocol = target.protocol();
        const tls_json = try listenerTls(protocol);
        defer a.free(tls_json);
        const metrics_port = try process.pickEphemeralTcpPort();
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"peer.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
            \\"listeners":[{{"name":"peer","protocol":"{s}","address":"127.0.0.1","port":0,"query_concurrency":128{s}}}],
            \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
            \\"rules":[{{"name":"static","request":[{{"match":{{"listener":["peer"]}},"actions":[{{"reply":{{"rcode":"NOERROR","ttl":600,"answer":[{{"name":"benchmark.listener.test","type":"A","data":"192.0.2.1"}}]}}}}]}}]}}]}}
        , .{ metrics_port, protocolName(protocol), tls_json });
        defer a.free(cfg);
        var child = try process.spawnWithConfig(tmp, "peer.json", cfg);
        errdefer process.cleanupChild(&child);
        try process.waitForStartup(tmp, "peer.log");
        const port = try process.listenerPort(tmp, "peer.log", "peer");
        return .{ .child = child, .port = port, .metrics_port = metrics_port };
    }

    fn requests(self: *Peer) !usize {
        var parsed = try stats(self.metrics_port);
        defer parsed.deinit();
        const listener = parsed.value.object.get("listeners").?.object.get("peer").?.object;
        try std.testing.expectEqual(0, listener.get("inflight").?.integer);
        return @intCast(listener.get("requests").?.integer);
    }
};

fn upstreamTls(target: Target) []const u8 {
    return switch (target) {
        .udp, .tcp => "",
        .auto_h1, .auto_h2, .dot, .doq => ",\"tls\":{\"insecure_skip_verify\":true}",
        inline .doh1, .doh2, .doh3 => |tag| ",\"tls\":{\"insecure_skip_verify\":true,\"alpn_protocols\":[\"" ++ (comptime alpn(tag.protocol())) ++ "\"]}",
    };
}

fn snapshot(port: u16, drain: bool) !std.json.Parsed(std.json.Value) {
    const deadline = runtime.time.monotonicNs() + std.time.ns_per_s;
    while (true) {
        var parsed = try stats(port);
        if (!drain) return parsed;
        var busy = parsed.value.object.get("listeners").?.object.get("bench").?.object.get("inflight").?.integer != 0;
        for (parsed.value.object.get("upstreams").?.object.values()) |server| busy = busy or server.object.get("inflight").?.integer != 0;
        if (!busy or runtime.time.monotonicNs() >= deadline) return parsed;
        parsed.deinit();
    }
}

fn retainedStreams(snapshot_value: std.json.Value) i64 {
    const listener = snapshot_value.object.get("listeners").?.object.get("bench").?.object;
    return listener.get("connections").?.object.get("runtime").?.object.get("quic_stream_used").?.integer;
}

fn acknowledge(peers: []Worker, port: u16, initial: i64) !i64 {
    var remaining = initial;
    const deadline = runtime.time.monotonicNs() + 250 * std.time.ns_per_ms;
    while (remaining > 0 and runtime.time.monotonicNs() < deadline) {
        var live = false;
        for (peers) |*peer| {
            if (peer.failure != null or (peer.protocol != .doq and peer.protocol != .doh3)) continue;
            live = true;
            // Each driver has its own wait fd. Bound a single turn so idle peers cannot starve others.
            try peer.finishTransport(@min(deadline, runtime.time.monotonicNs() + 5 * std.time.ns_per_ms));
        }
        if (!live) break;
        var snapshot_value = try stats(port);
        defer snapshot_value.deinit();
        remaining = retainedStreams(snapshot_value.value);
    }
    return remaining;
}

fn validate(case: Scenario, before: std.json.Value, after: std.json.Value, successes: usize, rejected: usize, first_count: usize, second_count: usize) !void {
    const workload = case.workload;
    try workload.checkCounts(successes, first_count, second_count);
    const accepted = if (case.profile == .upstream_limit) successes + rejected else successes;
    const before_listener = before.object.get("listeners").?.object.get("bench").?.object;
    const after_listener = after.object.get("listeners").?.object.get("bench").?.object;
    const before_runtime = before_listener.get("connections").?.object.get("runtime").?.object;
    const after_runtime = after_listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(@as(i64, @intCast(plan.warmup * case.clients)), before_listener.get("requests").?.integer);
    try std.testing.expectEqual(@as(i64, @intCast(plan.warmup * case.clients)), before_listener.get("responses").?.integer);
    try std.testing.expectEqual(0, before_listener.get("inflight").?.integer);
    try std.testing.expectEqual(0, before_runtime.get("admission_rejected_ingress_queue").?.integer);
    try std.testing.expectEqual(@as(i64, @intCast(accepted)), after_listener.get("requests").?.integer - before_listener.get("requests").?.integer);
    try std.testing.expectEqual(@as(i64, @intCast(successes)), after_listener.get("responses").?.integer - before_listener.get("responses").?.integer);
    try std.testing.expectEqual(0, after_listener.get("inflight").?.integer);
    if (case.profile == .reconnect or case.profile == .resumed) {
        const established = after_listener.get("connections").?.object.get("total").?.integer - before_listener.get("connections").?.object.get("total").?.integer;
        try std.testing.expectEqual(@as(i64, @intCast(successes)), established);
    }
    const budget = after.object.get("upstreams").?.object.get("local").?.object.get("budget_rejected_total").?.integer;
    if (case.profile == .upstream_limit) {
        try std.testing.expectEqual(@as(i64, @intCast(rejected)), budget);
    }
    try std.testing.expectEqual(@as(i64, @intCast(if (case.profile == .upstream_limit) 0 else rejected)), after_runtime.get("admission_rejected_ingress_queue").?.integer - before_runtime.get("admission_rejected_ingress_queue").?.integer);
    for ([_][]const u8{ "admission_rejected_connections", "admission_rejected_result_queue", "ingress_queue_dropped", "result_queue_dropped", "h2_stream_rejected", "quic_stream_rejected" }) |key| {
        if (case.profile == .connections and std.mem.eql(u8, key, "admission_rejected_connections")) {
            try std.testing.expectEqual(1, before_runtime.get(key).?.integer);
            try std.testing.expectEqual(1, after_runtime.get(key).?.integer);
            continue;
        }
        try std.testing.expectEqual(0, before_runtime.get(key).?.integer);
        try std.testing.expectEqual(0, after_runtime.get(key).?.integer);
    }
    const servers = [_][]const u8{ "local", "second" };
    for (servers[0..if (workload.twoServers()) @as(usize, 2) else 1], 0..) |name, i| {
        const old = before.object.get("upstreams").?.object.get(name).?.object;
        const current = after.object.get("upstreams").?.object.get(name).?.object;
        try std.testing.expectEqual(0, current.get("inflight").?.integer);
        if (case.profile != .upstream_limit) try std.testing.expectEqual(0, current.get("budget_rejected_total").?.integer);
        if (workload != .race and !(workload == .failover and i == 0) and !workload.refresh()) try std.testing.expectEqual(@as(i64, @intCast(if (i == 0) first_count else second_count)), current.get("success_total").?.integer - old.get("success_total").?.integer);
    }
    const prior = before.object.get("rules").?.object.get("evaluations").?.object;
    const current = after.object.get("rules").?.object.get("evaluations").?.object;
    const requests_run = switch (workload) {
        .packet => 0,
        .retry_mark => successes * 2,
        else => accepted,
    };
    const responses_run = if (workload == .retry_mark or workload == .rewrite_ttl) successes else 0;
    if (!workload.refresh()) try std.testing.expectEqual(@as(i64, @intCast(requests_run)), current.get("request").?.integer - prior.get("request").?.integer);
    try std.testing.expectEqual(@as(i64, @intCast(responses_run)), current.get("response").?.integer - prior.get("response").?.integer);
    if (workload.cacheName()) |name| {
        const old_hits = before.object.get("cache").?.object.get(name).?.object.get("hits").?.integer;
        const new_hits = after.object.get("cache").?.object.get(name).?.object.get("hits").?.integer;
        const expected_hits = if (workload.refresh()) successes else successes - first_count;
        try std.testing.expectEqual(@as(i64, @intCast(expected_hits)), new_hits - old_hits);
        const new = after.object.get("cache").?.object.get(name).?.object;
        const old = before.object.get("cache").?.object.get(name).?.object;
        const key: ?[]const u8 = switch (workload) {
            .expired => "expired_misses",
            .stale => "stale_hits",
            .prefetch => "prefetch_hits",
            .eviction => if (successes > 16) "evictions" else null,
            else => null,
        };
        if (key) |field| if (new.get(field).?.integer <= old.get(field).?.integer) return error.CachePathNotObserved;
        if (workload.refresh() and first_count == 0) return error.RefreshNotObserved;
    }
}

fn measure(report: *bench.Report, case: Scenario, id: usize, sample: usize, queries: usize) !void {
    const protocol = case.protocol;
    const workload = case.workload;
    const workers = case.workers;
    const count = case.clients;
    const capacity = case.listener_q;
    const target: ?Target = if (case.peer()) case.upstream else null;
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    var backend: ?Peer = if (target) |mode| try Peer.start(&tmp, mode) else null;
    defer if (backend) |*p| process.cleanupChild(&p.child);
    var upstream: fixtures.CountingUdpServer = .{ .allocator = std.heap.c_allocator };
    if (backend == null) try upstream.init(0, switch (workload) {
        .aaaa => .{ .fixed_aaaa = .{ .ip = proxy.ipv6 } },
        .negative, .nodata => .{ .reject = .{ .rcode = if (workload == .negative) 3 else 0, .soa = true } },

        else => .{ .fixed_a = .{ .ip = .{ 192, 0, 2, 1 }, .ttl = if (workload == .stale or workload == .expired) 1 else 600, .delay_ms = if (case.profile == .upstream_limit or workload == .adaptive_score or workload == .least_inflight) 1 else 0 } },
    });
    defer if (backend == null) upstream.deinit();
    const destination = case.upstream;
    const backend_port = if (backend) |p| p.port else upstream.port;

    var second: fixtures.CountingUdpServer = .{ .allocator = std.heap.c_allocator };
    if (workload.twoServers()) try second.init(0, .{ .fixed_a = .{ .ip = .{ 192, 0, 2, if (workload == .retry_mark) 3 else 1 }, .ttl = 600 } });
    defer if (workload.twoServers()) second.deinit();
    const extra = try workload.extraUpstreams(a, second.port);
    defer a.free(extra);
    const metrics_port = try process.pickEphemeralTcpPort();
    const tls_json = if (case.profile == .mixed_http) try a.dupe(u8,
        \\,"tls":{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["http/1.1","h2","h3"]}
    ) else try listenerTls(protocol);
    defer a.free(tls_json);
    var cache_buf: [256]u8 = undefined;
    const cache_limit: usize = if (workload == .eviction) 16 else if (workload.unique()) @max(1024, queries * 2) else 1024;
    const cache = if (workload.cacheName()) |name| try std.fmt.bufPrint(&cache_buf,
        \\,"cache":{{"{s}":{{"max_entries":{d},"min_ttl":0,"max_ttl":600,"negative_max_ttl":30{s}}}}}
    , .{ name, cache_limit, switch (workload) {
        .stale => ",\"stale_ttl\":30",
        .prefetch => ",\"prefetch_threshold\":1.0",
        else => "",
    } }) else "";
    var reservation: ?ports.DualProtocolPort = if (case.profile == .mixed_http) (try ports.reserve(1))[0] else null;
    defer if (reservation) |*r| r.deinit();
    const shared_port = if (reservation) |r| r.port else 0;
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}{s}}},
        \\"listeners":[{{"name":"bench","protocol":"{s}","address":"127.0.0.1","port":{d},"worker_count":{d},"query_concurrency":{d}{s}}}],
        \\"upstreams":[{{"server":{{"name":"local","protocol":"{s}","address":"127.0.0.1","port":{d},"query_concurrency":{d}{s}{s}}}}}{s}],
        \\{s}}}
    , .{ metrics_port, cache, protocolName(protocol), shared_port, workers, capacity, tls_json, protocolName(destination.protocol()), backend_port, case.server_u, if (workload == .failover) ",\"timeout\":20" else "", upstreamTls(destination), extra, workload.policy() });
    defer a.free(config);
    if (reservation) |*r| r.deinit();
    var child = try process.spawnWithConfig(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = if (shared_port != 0) shared_port else try process.listenerPort(&tmp, "dns.log", "bench");
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const traffic = try proxy.Traffic.prepare(arena.allocator(), workload, queries);
    const latencies = try a.alloc(u64, try std.math.mul(usize, count, queries));
    defer a.free(latencies);
    const rejections = try a.alloc(bool, latencies.len);
    defer a.free(rejections);
    var ready: std.Io.Event = .unset;
    var start: std.Io.Event = .unset;
    var done: std.Io.Event = .unset;
    var ready_count: std.atomic.Value(usize) = .init(0);
    var done_count: std.atomic.Value(usize) = .init(0);
    var peers: [4]Worker = undefined;
    var initialized: usize = 0;
    defer for (peers[0..initialized]) |*peer| peer.driver.deinit();
    for (peers[0..count], 0..) |*peer, i| {
        const transport = if (case.profile == .mixed_http) ([_]Protocol{ .doh1, .doh2, .doh3 })[i] else protocol;
        peer.* = .{
            .driver = try client.connect(transport, port),
            .protocol = transport,
            .port = port,
            .reconnect = case.profile == .reconnect,
            .resumed = case.profile == .resumed,
            .sequence = traffic.timed,
            .warm = traffic.warm,
            .latencies = latencies[i * queries ..][0..queries],
            .rejections = rejections[i * queries ..][0..queries],
            .allow_rejections = case.suite == .pressure,
            .discover = destination.auto(),
            .ready = &ready,
            .start = &start,
            .done = &done,
            .ready_count = &ready_count,
            .done_count = &done_count,
            .count = count,
            .window = case.inflight_per_client,
        };
        initialized += 1;
    }
    // Do not saturate shared budgets during preloading.
    if (case.suite == .pressure) for (peers[0..count]) |*peer| peer.warmup();
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer {
        start.set(std.testing.io);
        for (threads[0..started]) |thread| thread.join();
    }
    for (peers[0..count], threads[0..count]) |*peer, *thread| {
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{peer});
        started += 1;
    }
    ready.waitUncancelable(std.testing.io);
    // If any client failed preloading, no peer should enter the timed phase.
    for (peers[0..count]) |peer| if (peer.failure != null) {
        for (peers[0..count]) |*other| other.skip_measurement = true;
        break;
    };
    if (workload == .expired or workload == .stale) {
        // Cross the configured 1 s TTL outside the measured window. The replacement stays fresh.
        upstream.setBehavior(.{ .fixed_a = .{ .ip = .{ 192, 0, 2, 1 }, .ttl = 600 } });
        runtime.time.sleepNs(std.time.ns_per_s);
    }
    if (workload == .failover) upstream.setBehavior(.no_response);
    var connection_probe_ns: ?u64 = null;
    if (case.profile == .connections) {
        const t = runtime.time.monotonicNs();
        if (client.probe(protocol, port, traffic.warm[0])) |_| return error.ConnectionLimitBypassed else |_| {}
        connection_probe_ns = runtime.time.monotonicNs() - t;
    }
    var before = try stats(metrics_port);
    defer before.deinit();
    const upstream_before = if (backend) |*p| try p.requests() else upstream.queryCount();
    const second_before = if (workload.twoServers()) second.queryCount() else 0;
    const cpu_before = try cpu.readProcessCpu(std.testing.io);
    const begin = runtime.time.monotonicNs();
    start.set(std.testing.io);
    done.waitUncancelable(std.testing.io);
    const elapsed = runtime.time.monotonicNs() - begin;
    const cpu_after = try cpu.readProcessCpu(std.testing.io);
    for (threads[0..started]) |thread| thread.join();
    started = 0;
    var after = try snapshot(metrics_port, workload.refresh() or workload == .race);
    defer after.deinit();

    const first_count = (if (backend) |*p| try p.requests() else upstream.queryCount()) - upstream_before;
    const second_count = if (workload.twoServers()) second.queryCount() - second_before else 0;
    var ack_error: ?[]const u8 = null;
    const after_ack: ?i64 = if (case.profile == .reconnect or case.profile == .resumed) null else acknowledge(peers[0..count], metrics_port, retainedStreams(after.value)) catch |err| blk: {
        ack_error = @errorName(err);
        break :blk null;
    };
    var failures: [4]?[]const u8 = @splat(null);
    var failure: ?[]const u8 = null;
    var warmup_failed = false;
    var submitted: usize = 0;
    var completed: usize = 0;
    var http_errors: usize = 0;
    var servfail: usize = 0;
    for (peers[0..count], 0..) |*peer, i| {
        if (peer.failure) |err| {
            failures[i] = @errorName(err);
            failure = @errorName(err);
            warmup_failed = warmup_failed or !peer.measured;
        }
        submitted += peer.submitted_count;
        http_errors += peer.http_errors;
        servfail += peer.servfail;
        // Each client stores completions densely. Never read unused slots after a disconnect.
        const n = peer.completed_count;
        std.mem.copyForwards(u64, latencies[completed..][0..n], peer.latencies[0..n]);
        std.mem.copyForwards(bool, rejections[completed..][0..n], peer.rejections[0..n]);
        completed += n;
        peer.driver.deinit();
    }
    initialized = 0;
    const successes = partitionLatencies(latencies[0..completed], rejections[0..completed]);
    const rejected = completed - successes;
    var phase: []const u8 = if (warmup_failed) "warmup" else "measured";
    if (failure == null and ack_error != null) {
        failure = ack_error;
        phase = "ack";
    }
    if (failure == null and (submitted != latencies.len or completed != submitted)) failure = "IncompleteClientRun";
    if (failure == null) validate(case, before.value, after.value, successes, rejected, first_count, second_count) catch |err| {
        failure = @errorName(err);
        phase = "validation";
    };
    var closed = try snapshot(metrics_port, true);
    defer closed.deinit();
    const listener = closed.value.object.get("listeners").?.object.get("bench").?.object;
    var drained = listener.get("inflight").?.integer == 0;
    for (closed.value.object.get("upstreams").?.object.values()) |server| drained = drained and server.object.get("inflight").?.integer == 0;
    var recovery: ?bool = null;
    var recovery_error: ?[]const u8 = null;
    if (case.suite == .pressure) {
        recovery = true;
        client.probe(protocol, port, traffic.warm[0]) catch |err| {
            recovery_error = @errorName(err);
            recovery = false;
        };
    }
    if (failure == null and (!drained or recovery == false)) {
        failure = if (!drained) "InflightNotDrained" else "RecoveryFailed";
        phase = "recovery";
    }
    try process.stopGracefully(&child);
    try record(report, id, sample, latencies[0..successes], latencies[successes..completed], elapsed, .{
        .status = if (failure == null) "complete" else "failed",
        .phase = phase,
        .failure = failure,
        .errors = failures[0..count],
        .connection_probe_ns = connection_probe_ns,
        .submitted = submitted,
        .http_errors = http_errors,
        .servfail = servfail,
        .driver_cpu_ns = cpu_after.totalNs() -| cpu_before.totalNs(),
        .upstream_queries = first_count + second_count,
        .secondary_queries = second_count,
        .before = before.value,
        .after = after.value,
        .closed = closed.value,
        .streams_after_ack = after_ack,
        .ack_error = ack_error,
        .drained = drained,
        .recovery = recovery,
        .recovery_error = recovery_error,
    });
}

fn record(report: *bench.Report, id: usize, sample: usize, success: []u64, rejected: []u64, elapsed: u64, details: anytype) !void {
    std.mem.sort(u64, success, {}, std.sort.asc(u64));
    std.mem.sort(u64, rejected, {}, std.sort.asc(u64));
    try report.append(.{
        .id = id,
        .sample = sample,
        .details = details,
        .queries = success.len + rejected.len,
        .successes = success.len,
        .rejections = rejected.len,
        .elapsed_ns = elapsed,
        .p50_ns = percentile(success, 50),
        .p95_ns = percentile(success, 95),
        .p99_ns = percentile(success, 99),
        .max_ns = percentile(success, 100),
        .rejection_p50_ns = percentile(rejected, 50),
        .rejection_p95_ns = percentile(rejected, 95),
        .rejection_p99_ns = percentile(rejected, 99),
    });
}
fn partitionLatencies(latencies: []u64, rejections: []bool) usize {
    var successes: usize = 0;
    var tail = latencies.len;
    while (successes < tail) {
        if (!rejections[successes]) {
            successes += 1;
            continue;
        }
        tail -= 1;
        std.mem.swap(bool, &rejections[successes], &rejections[tail]);
        std.mem.swap(u64, &latencies[successes], &latencies[tail]);
    }
    return successes;
}

fn percentile(sorted: []const u64, percent: usize) ?u64 {
    if (sorted.len == 0) return null;
    return sorted[(sorted.len * percent - 1) / 100];
}

pub fn run(report: *bench.Report, cases: []const Scenario) !void {
    var previous: ?bench.Suite = null;
    var protocol: ?Protocol = null;
    for (cases, 0..) |case, id| {
        if (previous != case.suite or protocol != case.protocol) {
            try bench.progress("[{t}] {t}\n", .{ case.suite, case.protocol });
            previous = case.suite;
            protocol = case.protocol;
        }
        for (0..report.samples) |sample| {
            const execute: *const fn (*bench.Report, Scenario, usize, usize, usize) anyerror!void = if (case.profile == .direct) direct else measure;
            execute(report, case, id, sample, case.queries_per_client) catch |err| {
                try bench.progress("[{t}] {t} {t} W={d} clients={d} sample {d} failed ({t})\n", .{ case.suite, case.protocol, case.workload, case.workers, case.clients, sample + 1, err });
                try report.append(.{ .id = id, .sample = sample, .details = .{ .status = "failed", .phase = "fixture", .failure = @errorName(err) } });
            };
        }
    }
}

fn direct(report: *bench.Report, case: Scenario, id: usize, sample: usize, queries: usize) !void {
    const a = std.testing.allocator;
    var server = fixtures.CountingUdpServer{ .allocator = std.heap.c_allocator };
    try server.init(0, .{ .fixed_a = .{ .ip = .{ 192, 0, 2, 1 } } });
    defer server.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const traffic = try proxy.Traffic.prepare(arena.allocator(), .forward, queries);
    const latencies = try a.alloc(u64, queries);
    defer a.free(latencies);
    const rejections = try a.alloc(bool, queries);
    defer a.free(rejections);
    var ready: std.Io.Event = .unset;
    var start: std.Io.Event = .unset;
    var done: std.Io.Event = .unset;
    var ready_count: std.atomic.Value(usize) = .init(0);
    var done_count: std.atomic.Value(usize) = .init(0);
    var worker = Worker{ .driver = try client.connect(.udp, server.port), .port = server.port, .protocol = .udp, .reconnect = false, .warm = traffic.warm, .sequence = traffic.timed, .latencies = latencies, .rejections = rejections, .allow_rejections = false, .discover = false, .ready = &ready, .start = &start, .done = &done, .ready_count = &ready_count, .done_count = &done_count, .count = 1, .window = case.inflight_per_client };
    defer worker.driver.deinit();
    const thread = try std.Thread.spawn(.{}, Worker.run, .{&worker});
    defer {
        start.set(std.testing.io);
        thread.join();
    }
    ready.waitUncancelable(std.testing.io);
    const count = server.queryCount();
    const cpu_before = try cpu.readProcessCpu(std.testing.io);
    const begin = runtime.time.monotonicNs();
    start.set(std.testing.io);
    done.waitUncancelable(std.testing.io);
    const elapsed = runtime.time.monotonicNs() - begin;
    const cpu_after = try cpu.readProcessCpu(std.testing.io);
    if (worker.failure) |err| return err;
    try std.testing.expectEqual(queries, server.queryCount() - count);
    try record(report, id, sample, latencies, &.{}, elapsed, .{ .status = "complete", .submitted = queries, .upstream_queries = queries, .driver_cpu_ns = cpu_after.totalNs() -| cpu_before.totalNs() });
}

test "benchmark: latency groups preserve empty populations" {
    for ([_][4]bool{ .{ false, false, false, false }, .{ true, true, true, true }, .{ false, true, false, true } }, [_]usize{ 4, 0, 2 }) |mask, expected| {
        var latencies = [_]u64{ 10, 20, 30, 40 };
        var rejected = mask;
        const successes = partitionLatencies(&latencies, &rejected);
        try std.testing.expectEqual(expected, successes);
        for (latencies[0..successes], rejected[0..successes]) |latency, flag| {
            try std.testing.expect(!flag);
            try std.testing.expect(!mask[latency / 10 - 1]);
        }
        for (latencies[successes..], rejected[successes..]) |latency, flag| {
            try std.testing.expect(flag);
            try std.testing.expect(mask[latency / 10 - 1]);
        }
    }
    try std.testing.expectEqual(@as(?u64, 100), percentile(&.{ 1, 100 }, 99));
    try std.testing.expect(percentile(&.{}, 50) == null);
    try std.testing.expect(percentile(&.{}, 99) == null);
    try std.testing.expectEqual(@as(?u64, 7), percentile(&.{7}, 99));
    try std.testing.expectEqual(@as(?u64, 3), percentile(&.{ 1, 3, 5 }, 50));
}
