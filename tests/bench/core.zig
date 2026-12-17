// In-process production paths. Fixtures, calibration and report writes are outside timed batches.
const std = @import("std");
const wiz = @import("wizdns");
const ti = wiz.internals;
const bench = @import("main.zig");
const timer = @import("measure.zig");
const types = wiz.config.types;
const dns = wiz.wire.dns;
const tracker = ti.outbound.dns_client.async_request_tracker;
const Queue = wiz.runtime.shared_queue.Queue(usize);
const tls = ti.transport.tls.context;
const a = std.heap.c_allocator;
const domain = "benchmark.listener.test";
const cfg = types.Config{
    .listeners = &.{.{ .name = "bench", .protocol = "doh", .address = "127.0.0.1", .port = 443, .tls = .{ .cert_file = "server.crt", .key_file = "server.key", .alpn_protocols = &.{ "h2", "http/1.1", "h3" } } }},
    .upstreams = &.{.{ .server = .{ .name = "local", .protocol = "udp", .address = "127.0.0.1", .port = 53 } }},
    .rules = &.{.{ .name = "block", .request = &.{.{ .match = .{ .qname = .{ .full = &.{domain} } }, .actions = &.{.{ .reject = .{ .rcode = "NXDOMAIN" } }} }} }},
};

pub const Task = enum {
    load_config,
    validate_config,
    plan_listener,
    plan_upstream,

    parse_ipv4,
    parse_ipv6,

    parse_question,
    validate_answer,
    parse_ecs,
    parse_dnssec_do,
    build_txt,
    build_mx,
    validate_https,
    validate_svcb,
    build_cname_chain,
    truncate_1232,
    validate_4k,
    queue_contended,
    build_nxdomain,
    build_aaaa,
    validate_32_answers,
    truncate_udp,
    analyze_32_ttls,

    packet_key_ecs,
    packet_key_source,
    packet_key,
    response_key,

    packet_hit,
    packet_miss,
    policy_miss,
    packet_replace,
    packet_eviction,

    build_domain_index,
    domain_hit,
    domain_miss,
    cidr_ipv4,
    cidr_ipv6,
    cidr_miss,

    build_rule_index,
    indexed_first,
    indexed_last,
    indexed_miss,
    rule_hit,
    rule_miss,

    queue_roundtrip,
    queue_batch_32,
    track_request,
    track_reverse_32,

    doh_get,
    doh_post,
    qname_hash,
    adaptive_score,

    request_metrics,
    metrics_snapshot,
    stats_json,
    prometheus,

    tcp_connect,
    tcp_tls_handshake,
};

pub fn operation(comptime task: Task, ctx: anytype, i: usize) !void {
    switch (task) {
        .load_config => {
            const loaded = try wiz.config.loader.load(std.testing.io, a, ctx);
            defer loaded.deinit();
            if (loaded.value.rules.len != 1) return error.InvalidConfig;
        },
        .validate_config => try wiz.config.validator.validate(ctx, a),
        .plan_listener => {
            const plans = try ti.app.listener_plan.create(a, ctx.listeners);
            defer a.free(plans);
            if (!plans[0].http.http3 or !plans[0].http.http1) return error.InvalidPlan;
        },
        .plan_upstream => {
            const plan = try ti.app.upstream_plan.create("auto", "doh", "127.0.0.1", 443, null, null, null, null, 64);
            if (plan.drivers + plan.fallback_h1_drivers != 64) return error.InvalidPlan;
            std.mem.doNotOptimizeAway(&plan);
        },
        .parse_ipv4, .parse_ipv6 => {
            const addr = try wiz.platform.compat.dns_resolve.parseIpLiteral(ctx, @truncate(i));
            std.mem.doNotOptimizeAway(&addr);
        },
        .parse_question => {
            const question = try dns.response_validation.queryExpectation(ctx);
            std.mem.doNotOptimizeAway(&question);
        },
        .validate_svcb, .validate_https, .validate_4k, .validate_32_answers, .validate_answer => try dns.response_validation.validateResponseMatchesQuery(ctx.answer, ctx.packet),
        .queue_contended => unreachable, // Uses synchronized producers and a separate timing boundary.
        .build_txt, .build_mx, .build_cname_chain => {
            const body = try dns.buildReplyResponse(ctx.packet, 0, .{}, ctx.records, &.{}, &.{}, a);
            defer a.free(body);
            try dns.response_validation.validateResponseMatchesQuery(body, ctx.packet);
        },
        .truncate_1232 => {
            var buf: [1232]u8 = undefined;
            const truncated = try dns.truncateResponseForUdp(ctx, buf.len, &buf);
            if ((try dns.parseHeader(truncated)).tc != 1) return error.NotTruncated;
        },
        .parse_dnssec_do => {
            const opt = try dns.edns.parseEdnsFromPacket(ctx, a) orelse return error.MissingOpt;
            defer opt.deinitView(a);
            if (!opt.dnssec_ok or opt.udp_size != 1232) return error.WrongEdns;
        },
        .parse_ecs => {
            const opt = try dns.edns.parseEdnsFromPacket(ctx, a) orelse return error.MissingOpt;
            defer opt.deinitView(a);
            const subnet = dns.edns.findEdnsOption(&opt, .CLIENT_SUBNET) orelse return error.MissingSubnet;
            const parsed = try dns.edns.EcsOption.parse(subnet.data);
            std.mem.doNotOptimizeAway(&parsed);
        },
        .build_nxdomain, .build_aaaa => {
            const response = if (task == .build_nxdomain) try dns.buildRejectResponse(ctx, 3, a) else try dns.buildHostsResponseWithOptions(ctx, &.{"2001:db8::1"}, 28, .{}, 600, a);
            defer a.free(response);
            if (try dns.response_validation.validateResponseRcode(response) != (if (task == .build_nxdomain) @as(u16, 3) else 0)) return error.WrongRcode;
        },
        .truncate_udp => {
            var buf: [512]u8 = undefined;
            const truncated = try dns.truncateResponseForUdp(ctx, buf.len, &buf);
            if ((try dns.parseHeader(truncated)).tc != 1) return error.NotTruncated;
        },
        .analyze_32_ttls => {
            const analysis = try dns.cache_packet.analyze(ctx, 1, 300);
            if (analysis.ttl_count != 32 or analysis.lifetime != 600) return error.WrongAnalysis;
        },
        .packet_key_ecs, .packet_key_source => {
            const key = try ti.query_cache_key.packet(domain, 1, 1, "bench", ctx.source, true, ctx.packet, .datagram);
            std.mem.doNotOptimizeAway(key.ptr);
        },
        .packet_key, .response_key => {
            const key = if (task == .packet_key)
                try ti.query_cache_key.packet(domain, 1, 1, "bench", null, false, ctx, .datagram)
            else
                try ti.query_cache_key.response(domain, 1, 1, "bench", "local", 0, ctx, .stream);
            std.mem.doNotOptimizeAway(key.ptr);
        },
        .packet_hit, .packet_miss => {
            const hit = try ctx.cache.lookup(if (task == .packet_hit) "present" else "missing", ctx.packet, 1, a);
            if (hit) |value| {
                defer a.free(value.packet);
                if (task == .packet_miss or value.packet.len != ctx.answer.len) return error.UnexpectedHit;
                std.mem.doNotOptimizeAway(value.packet.ptr);
            } else if (task == .packet_hit) return error.UnexpectedMiss;
        },
        .policy_miss => {
            if (try ctx.cache.lookup("present", ctx.packet, 2, a)) |hit| {
                defer a.free(hit.packet);
                return error.UnexpectedHit;
            }
        },
        .packet_eviction => {
            const key = ctx.names[ctx.cursor.* % ctx.names.len];
            ctx.cursor.* +%= 1;
            if (!try ctx.cache.store(key, ctx.answer, 1, 1)) return error.CacheStoreFailed;
        },
        .build_domain_index => {
            var manager = try wiz.resources.ResourceManager.init(std.testing.io, a, null);
            defer manager.deinit();
            try manager.addResource(ctx);
            manager.freeze();
        },
        .cidr_ipv4, .cidr_ipv6, .cidr_miss => {
            if (ctx.manager.isAddrInResource("networks", ctx.addr) != (task != .cidr_miss)) return error.WrongNetworkMatch;
        },
        .build_rule_index => {
            var engine = try wiz.rules.RuleEngine.init(ctx, null, a);
            defer engine.deinit();
        },
        .indexed_first, .indexed_last, .indexed_miss => {
            const result = try ctx.engine.evaluateRequest(&.{ .request_id = "BENCH001", .query_domain = ctx.name, .query_domain_lower = ctx.name, .query_type = 1 });
            defer result.deinit(a);
            if (result.matched_rule_index != ctx.expected) return error.InvalidRuleMatch;
        },
        .packet_replace => if (!try ctx.cache.store("present", ctx.answer, 1, 1)) return error.CacheStoreFailed,
        .domain_hit, .domain_miss => {
            const hit = try ctx.manager.isDomainInResource("list", if (task == .domain_hit) ctx.names[i % ctx.names.len] else "absent.example");
            if (hit != (task == .domain_hit)) return error.InvalidDomainMatch;
        },
        .rule_hit, .rule_miss => {
            const name = if (task == .rule_hit) domain else "absent.example";
            const result = try ctx.evaluateRequest(&.{ .request_id = "BENCH001", .query_domain = name, .query_domain_lower = name, .query_type = 1 });
            defer result.deinit(a);
            if ((result.matched_rule_index != null) != (task == .rule_hit)) return error.InvalidRuleMatch;
        },
        .queue_roundtrip => {
            var item: [1]usize = undefined;
            if (ctx.push(i) != .queued or ctx.drainTo(&item) != 1 or item[0] != i) return error.QueueMismatch;
        },
        .queue_batch_32 => {
            var items: [32]usize = undefined;
            for (0..32) |j| if (ctx.push(j) != .queued) return error.QueueMismatch;
            if (ctx.drainTo(&items) != 32 or items[31] != 31) return error.QueueMismatch;
        },
        .track_reverse_32 => {
            for (0..32) |j| {
                const record = try ctx.reserve();
                record.* = .{ .token = j + 1, .deadline_ns = j + 1 };
                ctx.register(record);
            }
            for (0..32) |j| {
                if (ctx.nextDeadline() != 1 or ctx.remove(32 - j) == null) return error.TrackerMismatch;
            }
        },
        .track_request => {
            const record = try ctx.reserve();
            record.* = .{ .token = i, .deadline_ns = i + 1 };
            ctx.register(record);
            const deadline = ctx.nextDeadline();
            if (ctx.remove(i) == null or deadline != i + 1) return error.TrackerMismatch;
        },
        .doh_get, .doh_post => {
            const meta = try ti.ingress.doh.request_validate.validateRequestMeta(.{
                .method = if (task == .doh_get) .get else .post,
                .path = if (task == .doh_get) ctx.path else "/dns-query",
                .content_type = "application/dns-message",
            });
            var scratch: [512]u8 = undefined;
            const decoded = try ti.ingress.doh.request_decode.prepareDnsQueryWithGetScratch(a, .{
                .protocol = .http2,
                .method = meta.method,
                .path = meta.path,
                .content_type = "application/dns-message",
                .body = if (task == .doh_get) "" else ctx.packet,
            }, .borrowed, &scratch);
            defer decoded.deinit(a);
            if (!std.mem.eql(u8, decoded.bytes, ctx.packet)) return error.InvalidDnsBody;
        },
        .qname_hash => std.mem.doNotOptimizeAway(ti.upstream.strategy.hashDomain(ctx[i % ctx.len])),
        .metrics_snapshot => {
            var snapshot = try ctx.snapshot(a);
            defer snapshot.deinit(a);
        },
        .tcp_connect => {
            const pair = try @import("../support/core/tcp_pair.zig").TcpPair.init();
            defer pair.deinit();
        },
        .adaptive_score => {
            ctx.record((1 + i % 50) * std.time.ns_per_ms, i % 20 != 0);
            std.mem.doNotOptimizeAway(ctx.getScore());
        },
        .request_metrics => {
            ctx.noteRequest("bench", null, 1);
            ctx.noteFinalResponse("bench", 0);
            ctx.observeRequestDuration("bench", i % std.time.ns_per_s);
        },
        .stats_json, .prometheus => {
            var writer = std.Io.Writer.fixed(ctx.buffer);
            if (task == .stats_json) try ti.observability.metrics_format_json.formatJson(ctx.snapshot, &writer) else try ti.observability.metrics_format.formatPrometheus(ctx.snapshot, &writer);
            if (writer.end == 0) return error.EmptyOutput;
            std.mem.doNotOptimizeAway(writer.buffer.ptr);
        },
        .tcp_tls_handshake => {
            const pair = try @import("../support/core/tcp_pair.zig").TcpPair.init();
            defer pair.deinit();
            var server = try tls.TLSSession.init(&ctx.server_context, pair.local, null);
            defer server.deinit();
            var client = try tls.TLSSession.init(&ctx.client_context, pair.peer, null);
            defer client.deinit();
            _ = try @import("../support/tls/nonblocking_pair.zig").handshake(&client, &server);
        },
    }
}

pub fn measure(report: *bench.Report, module: []const u8, comptime task: Task, ctx: anytype) !void {
    try timer.timed(operation, "core", comptime unit(task), report, module, task, ctx);
}
fn unit(comptime task: Task) []const u8 {
    return switch (task) {
        .queue_batch_32, .track_reverse_32 => "batch32",
        .tcp_connect, .tcp_tls_handshake => "connection",
        .build_domain_index, .build_rule_index => "index",
        .packet_hit, .packet_miss, .policy_miss, .rule_hit, .rule_miss, .domain_hit, .domain_miss, .indexed_first, .indexed_last, .indexed_miss, .cidr_ipv4, .cidr_ipv6, .cidr_miss => "lookup",
        .stats_json, .prometheus, .metrics_snapshot => "snapshot",
        .packet_key, .packet_key_ecs, .packet_key_source, .response_key, .parse_question, .parse_ecs, .doh_get, .doh_post => "query",
        else => "op",
    };
}

pub fn run(report: *bench.Report) !void {
    try bench.progress("[core] production operations\n", .{});
    try setup(report);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var names: [1024][]const u8 = undefined;
    for (&names, 0..) |*name, i| name.* = try arena.allocator().print("item{d}.example", .{i});
    try packets(report, &names);
    try policy(report, &names);
    try dispatch(report, &names);
    try diagnostics(report);
    try connections(report);
}

fn setup(report: *bench.Report) !void {
    const tmpdir = @import("../support/core/tmpdir.zig");
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "bench.json",
        \\{"listeners":[{"name":"bench","protocol":"udp","address":"127.0.0.1","port":5353}],
        \\"upstreams":[{"server":{"name":"local","protocol":"udp","address":"127.0.0.1","port":53}}],
        \\"rules":[{"name":"route","request":[{"match":{"qname":{"full":["benchmark.listener.test"]}},"actions":[{"forward":{"upstream":"local"}}]}]}]}
    );
    const path_config = try tmp.pathAlloc(a, "bench.json");
    defer a.free(path_config);
    try measure(report, "config", .load_config, path_config);
    try measure(report, "config", .validate_config, &cfg);
    try measure(report, "app", .plan_listener, &cfg);
    try measure(report, "app", .plan_upstream, {});
    try measure(report, "platform", .parse_ipv4, "192.0.2.1");
    try measure(report, "platform", .parse_ipv6, "2001:db8:1234::53");
}

fn packets(report: *bench.Report, names: []const []const u8) !void {
    const packet = try @import("../support/dns/dns_helpers.zig").buildDnsQuery(a, 123, domain, 1);
    defer a.free(packet);
    const answer = try dns.buildHostsResponseWithOptions(packet, &.{"192.0.2.1"}, 1, .{}, 600, a);
    defer a.free(answer);
    try @import("records.zig").run(report, packet);
    try measure(report, "wire", .parse_question, packet);
    try measure(report, "wire", .validate_answer, .{ .packet = packet, .answer = answer });
    const ipv6 = try dns.address_query.buildQueryPacket(a, domain, 28);
    defer a.free(ipv6);
    const ips: [32][]const u8 = @splat("192.0.2.1");
    const large = try dns.buildHostsResponseWithOptions(packet, &ips, 1, .{}, 600, a);
    defer a.free(large);
    var builder = dns.edns.EdnsOptBuilder.init(a);
    defer builder.deinit();
    const subnet = try dns.edns.EcsOption.fromCidr("192.0.2.0/24", a);
    defer a.free(subnet.address);
    try builder.setEcs(&subnet);
    const opt = try builder.build();
    defer opt.deinitOwned(a);
    const ecs = try dns.modifyEdns(packet, &opt, a);
    defer a.free(ecs);
    try measure(report, "wire", .parse_ecs, ecs);
    try measure(report, "wire", .build_nxdomain, packet);
    try measure(report, "wire", .build_aaaa, ipv6);
    try measure(report, "wire", .validate_32_answers, .{ .packet = packet, .answer = large });
    try measure(report, "wire", .truncate_udp, large);
    try measure(report, "wire", .analyze_32_ttls, large);
    const parse = wiz.platform.compat.dns_resolve.parseIpLiteral;
    try measure(report, "query", .packet_key_source, .{ .source = try parse("192.0.2.1", 53), .packet = packet });
    try measure(report, "query", .packet_key_ecs, .{ .source = try parse("192.0.2.1", 53), .packet = ecs });
    try measure(report, "query", .packet_key, packet);
    try measure(report, "query", .response_key, packet);
    var encoded: [512]u8 = undefined;
    const path = try a.print("/dns-query?dns={s}", .{std.base64.url_safe_no_pad.Encoder.encode(&encoded, packet)});
    defer a.free(path);
    inline for (.{ Task.doh_get, Task.doh_post }) |task|
        try measure(report, "ingress", task, .{ .packet = packet, .path = path });
    const cache = try wiz.cache.PacketCache.init(a, @import("../support/cache_options.zig").make(128, 1024 * 1024));
    defer cache.deinit();
    if (!try cache.store("present", answer, 1, 1)) return error.CacheStoreFailed;
    inline for (.{ Task.packet_hit, Task.packet_miss, Task.policy_miss, Task.packet_replace }) |task|
        try measure(report, "cache", task, .{ .cache = cache, .packet = packet, .answer = answer });

    var cursor: usize = 0;
    try measure(report, "cache", .packet_eviction, .{ .cache = cache, .names = names, .answer = answer, .cursor = &cursor });
    if (cache.stats().evictions == 0) return error.NoEviction;
}

fn policy(report: *bench.Report, names: []const []const u8) !void {
    const parse = wiz.platform.compat.dns_resolve.parseIpLiteral;
    var manager = try wiz.resources.ResourceManager.init(std.testing.io, a, null);
    defer manager.deinit();
    const list = wiz.resources.types.ResourceConfig{ .name = "list", .type = .@"inline", .format = .domain_list, .source = .{ .@"inline" = .{ .data = names } } };
    try measure(report, "resources", .build_domain_index, list);
    try manager.addResource(list);
    try manager.addResource(.{ .name = "networks", .type = .@"inline", .format = .addr_list, .source = .{ .@"inline" = .{ .data = &.{ "192.0.2.0/24", "2001:db8::/32" } } } });
    manager.freeze();
    inline for (.{ Task.domain_hit, Task.domain_miss }) |task|
        try measure(report, "resources", task, .{ .manager = &manager, .names = names });
    inline for (.{ Task.cidr_ipv4, Task.cidr_ipv6, Task.cidr_miss }, .{ "192.0.2.1", "2001:db8::1", "198.51.100.2" }) |task, ip|
        try measure(report, "resources", task, .{ .manager = &manager, .addr = try parse(ip, 0) });
    var rules: [256]types.Rule = undefined;
    var matches: [256]types.RequestRule = undefined;
    for (&rules, &matches, 0..) |*rule, *request, i| {
        request.* = .{ .match = .{ .qname = .{ .full = names[i..][0..1] } }, .actions = cfg.rules[0].request.?[0].actions };
        rule.* = .{ .name = names[i], .request = matches[i..][0..1] };
    }
    try measure(report, "rules", .build_rule_index, &rules);
    var indexed = try wiz.rules.RuleEngine.init(&rules, null, a);
    defer indexed.deinit();
    inline for (.{ Task.indexed_first, Task.indexed_last, Task.indexed_miss }, .{ 0, 255, 256 }) |task, i|
        try measure(report, "rules", task, .{ .engine = &indexed, .name = names[i], .expected = if (i == 256) @as(?usize, null) else @as(?usize, i) });
    var engine = try wiz.rules.RuleEngine.init(cfg.rules, null, a);
    defer engine.deinit();
    try measure(report, "rules", .rule_hit, &engine);
    try measure(report, "rules", .rule_miss, &engine);
}

fn dispatch(report: *bench.Report, names: []const []const u8) !void {
    var pool = try Queue.Storage.init(a, 128);
    defer pool.deinit();
    var queue = Queue.init(&pool);
    defer queue.deinit();
    try measure(report, "runtime", .queue_roundtrip, &queue);
    try measure(report, "runtime", .queue_batch_32, &queue);
    try @import("contention.zig").run(report);
    var requests = try tracker.Records(tracker.Record).initOwned(a, 128);
    defer requests.deinit();
    try measure(report, "outbound", .track_request, &requests);
    try measure(report, "outbound", .track_reverse_32, &requests);
    try measure(report, "upstream", .qname_hash, names);
    var scores = ti.upstream.strategy.UpstreamStats.init();
    try measure(report, "upstream", .adaptive_score, &scores);
}

fn diagnostics(report: *bench.Report) !void {
    const collector = try wiz.observability.metrics.MetricsCollector.init(std.testing.io, a, cfg.listeners, cfg.rules, cfg.upstreams);
    defer collector.deinit();
    try measure(report, "observability", .request_metrics, collector);
    try measure(report, "observability", .metrics_snapshot, collector);
    var snapshot = try collector.snapshot(a);
    defer snapshot.deinit(a);
    const buf = try a.alloc(u8, 256 * 1024);
    defer a.free(buf);
    inline for (.{ Task.stats_json, Task.prometheus }) |task|
        try measure(report, "observability", task, .{ .buffer = buf, .snapshot = snapshot });
}

fn connections(report: *bench.Report) !void {
    try measure(report, "transport", .tcp_connect, {});
    var pair = try @import("../support/tls/nonblocking_pair.zig").Pair.init();
    defer pair.deinit();
    try measure(report, "transport", .tcp_tls_handshake, &pair);
}
