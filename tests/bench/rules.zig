// Resource and rule scale fixtures share production operations with the small module benchmarks.
const std = @import("std");
const wiz = @import("wizdns");
const bench = @import("main.zig");
const core = @import("core.zig");
const a = std.heap.c_allocator;
const types = wiz.config.types;
pub const Scale = enum { build_100k, domain_hit_100k, domain_miss_100k, cidr_hit_1k, cidr_miss_1k, suffix_1k, regex_100, exact_1k, miss_1k, normalized_hit, normalized_miss, normalized_resume, full_first, full_middle, full_last, suffix_last, mixed_last, regex_batch, inline_4, inline_16, inline_64, inline_1k, build_inline, resource_single, resource_repeat, resource_many, marks_4, marks_256, marks_metrics, mixed_regex_hit, mixed_regex_miss, full_100x100, full_10000x1, build_full_10k, resume_10k, overlap_64, time_same, time_mixed, rr_single, rr_many, validated_rr_many, edns_fields, dual_cache_miss, escaped_cache_miss, srs_suffix, srs_escaped, long_full_miss_100k, long_suffix_hit, zone_escaped, hosts_escaped, adguard_escaped };
fn timed(report: *bench.Report, module: []const u8, comptime task: Scale, ctx: anytype) !void {
    try @import("measure.zig").timed(scaleOperation, "rules", if (task == .build_100k or task == .build_inline or task == .build_full_10k) "index" else "lookup", report, module, task, ctx);
}

fn scaleOperation(comptime task: Scale, ctx: anytype, i: usize) !void {
    switch (task) {
        .build_100k => try core.operation(.build_domain_index, ctx, i),
        .domain_hit_100k => try core.operation(.domain_hit, ctx, i),
        .domain_miss_100k => try core.operation(.domain_miss, ctx, i),
        .cidr_hit_1k => try core.operation(.cidr_ipv4, ctx, i),
        .cidr_miss_1k => try core.operation(.cidr_miss, ctx, i),
        .resource_single, .resource_repeat, .resource_many => {
            const result = try ctx.engine.evaluateRequest(&.{ .query_domain_lower = "absent.example", .resource_manager = ctx.manager });
            defer result.deinit(a);
            if (result.matched_rule_index != null) return error.InvalidRuleMatch;
        },
        .marks_4, .marks_256, .marks_metrics => {
            var marks: wiz.internals.rules.request_match.MarkList = .empty;
            defer marks.deinit(a);
            const result = try ctx.engine.evaluateRequest(&.{ .marks = &marks });
            defer result.deinit(a);
            if (result.matched_rule_index != ctx.last or result.action != .reject_drop) return error.InvalidRuleMatch;
        },
        .zone_escaped, .hosts_escaped, .adguard_escaped => {
            const result = try ctx.engine.evaluateNormalizedRequestFromIndex(&.{ .query_domain_lower = ctx.name, .resource_manager = ctx.manager }, null);
            defer result.deinit(a);
            if (result.matched_rule_index != 0) return error.InvalidRuleMatch;
        },
        .normalized_hit, .normalized_miss, .long_full_miss_100k, .long_suffix_hit => {
            const result = try ctx.engine.evaluateNormalizedRequestFromIndex(&.{ .request_id = "BENCH001", .query_domain = ctx.name, .query_domain_lower = ctx.name, .query_type = 1 }, null);
            defer result.deinit(a);
            if (result.matched_rule_index != ctx.expected) return error.InvalidRuleMatch;
        },
        .normalized_resume => {
            const result = try ctx.evaluateNormalizedRequestFromIndex(&.{ .query_type = 1 }, 9999);
            defer result.deinit(a);
            if (result.matched_rule_index != 9999) return error.InvalidRuleMatch;
        },
        .resume_10k => {
            const result = try ctx.evaluateRequestFromIndex(&.{ .query_type = 1 }, 9999);
            defer result.deinit(a);
            if (result.matched_rule_index != 9999) return error.InvalidRuleMatch;
        },
        .srs_suffix, .srs_escaped => {
            const name = if (task == .srs_suffix) "abc.s.test" else "abc\\.s.test";
            if ((try wiz.internals.resources.format.sing_box_match.matchNormalized(ctx, name)) != (task == .srs_suffix)) return error.InvalidRuleMatch;
        },
        .edns_fields, .dual_cache_miss, .escaped_cache_miss => {
            var op = wiz.query.operation.Operation.init();
            defer op.deinit();
            var result = try op.startForwardOnly(.{
                .dispatcher = ctx.dispatcher,
                .target = ctx.dispatcher.upstream,
                .query_packet = ctx.packet,
                .request_id = "BENCH001".*,
                .allocator = a,
                .record_client_metrics = false,
                .completion_ctx = ctx.dispatcher,
                .completion_fn = struct {
                    fn complete(_: *anyopaque, _: u64, _: wiz.query.operation.UpstreamCompletion) void {
                        unreachable;
                    }
                }.complete,
            });
            defer result.deinit();
            if (task == .edns_fields) {
                if (result != .drop) return error.InvalidRuleMatch;
            } else if (result != .pending_upstream or op.pending_query.?.packet_cache_key == null or op.pending_query.?.response_cache_key == null) return error.InvalidCacheMiss;
        },
        .validated_rr_many => {
            const result = try ctx.engine.evaluateResponseWithLayout(ctx.answer, ctx.header, null, null, 0, a, ctx.layout);
            defer result.deinit(a);
            if (result.action == null or result.action.? != .reject_rcode) return error.InvalidRuleMatch;
        },
        .rr_single, .rr_many => {
            const result = try ctx.engine.evaluateResponse(ctx.answer, ctx.header, null, null, 0, a);
            defer result.deinit(a);
            if (result.action == null or result.action.? != .reject_rcode) return error.InvalidRuleMatch;
        },
        .build_full_10k, .build_inline => try core.operation(.build_rule_index, ctx, i),
        .inline_4, .inline_16, .inline_64, .inline_1k => {
            const result = try ctx.engine.evaluateRequest(&.{ .source_addr = ctx.addr });
            defer result.deinit(a);
            if (result.matched_rule_index != 0) return error.InvalidRuleMatch;
        },
        else => try core.operation(.indexed_last, ctx, i),
    }
}

pub fn run(report: *bench.Report) !void {
    try bench.progress("[rules] domain and address resources, exact, suffix and regex rules\n", .{});
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const mem = arena.allocator();
    const names = try mem.alloc([]const u8, 100000);
    for (names, 0..) |*name, i| name.* = try mem.print("item{d}.example", .{i});
    const list = wiz.resources.types.ResourceConfig{ .name = "list", .type = .@"inline", .format = .domain_list, .source = .{ .@"inline" = .{ .data = names } } };
    try timed(report, "resources", Scale.build_100k, list);
    var manager = try wiz.resources.ResourceManager.init(std.testing.io, a, null);
    defer manager.deinit();
    try manager.addResource(list);
    const networks = try mem.alloc([]const u8, 1000);
    for (networks, 0..) |*name, i| name.* = try mem.print("10.{d}.{d}.0/24", .{ i / 256, i % 256 });
    try manager.addResource(.{ .name = "networks", .type = .@"inline", .format = .addr_list, .source = .{ .@"inline" = .{ .data = networks } } });
    var resources: [16][]const u8 = undefined;
    for (&resources, 0..) |*name, i| {
        name.* = try mem.print("domains-{d}", .{i});
        var small = list;
        small.name = name.*;
        small.source.@"inline".data = names[0..16];
        try manager.addResource(small);
    }
    manager.freeze();
    inline for (.{ Scale.domain_hit_100k, Scale.domain_miss_100k }) |task| try timed(report, "resources", task, .{ .manager = &manager, .names = names });
    inline for (.{ Scale.cidr_hit_1k, Scale.cidr_miss_1k }, .{ "10.3.231.1", "192.0.2.1" }) |task, ip|
        try timed(report, "resources", task, .{ .manager = &manager, .addr = try wiz.platform.compat.dns_resolve.parseIpLiteral(ip, 0) });
    inline for (.{ Scale.suffix_1k, Scale.regex_100, Scale.exact_1k, Scale.miss_1k }) |task| {
        const n = if (task == .regex_100) 100 else 1000;
        const rules = try mem.alloc(types.Rule, n);
        const matches = try mem.alloc(types.RequestRule, n);
        const patterns = try mem.alloc([]const u8, n);
        for (rules, matches, 0..) |*rule, *request, i| {
            patterns[i] = if (task == .regex_100) try mem.print("^item{d}[.]example$", .{i}) else names[i];
            const value = patterns[i..][0..1];
            request.* = .{ .match = .{ .qname = switch (task) {
                .regex_100 => .{ .regex = value },
                .suffix_1k => .{ .suffix = value },
                else => .{ .full = value },
            } }, .actions = &.{.{ .reject = .{ .rcode = "NXDOMAIN" } }} };
            rule.* = .{ .name = names[i], .request = matches[i..][0..1] };
        }
        var engine = try wiz.rules.RuleEngine.init(rules, null, a);
        defer engine.deinit();
        if (task == .exact_1k) {
            try timed(report, "rules", .normalized_hit, .{ .engine = &engine, .name = names[n - 1], .expected = @as(?usize, n - 1) });
            try timed(report, "rules", .normalized_miss, .{ .engine = &engine, .name = names[n], .expected = @as(?usize, null) });
        }
        const name = if (task == .suffix_1k) "sub.item999.example" else names[if (task == .miss_1k) n else n - 1];
        try timed(report, "rules", task, .{ .engine = &engine, .name = name, .expected = if (task == .miss_1k) @as(?usize, null) else @as(?usize, n - 1) });
    }

    const reject = &[_]types.Action{.{ .reject = .{ .rcode = "NXDOMAIN" } }};
    const regex = try mem.alloc([]const u8, 100);
    for (regex, 0..) |*pattern, i| pattern.* = try mem.print("^item{d}[.]example$", .{i});
    inline for (.{ Scale.full_first, Scale.full_middle, Scale.full_last, Scale.suffix_last, Scale.regex_batch }, .{ 0, 5000, 9999, 9999, 99 }) |task, pos| {
        const matcher: types.DomainMatcher = switch (task) {
            .regex_batch => .{ .regex = regex },
            .suffix_last => .{ .suffix = names[0..10000] },
            else => .{ .full = names[0..10000] },
        };
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "batch", .request = &.{.{ .match = .{ .qname = matcher }, .actions = reject }} }}, null, a);
        defer engine.deinit();
        try timed(report, "rules", task, .{ .engine = &engine, .name = names[pos], .expected = @as(?usize, 0) });
    }
    const mixed = try mem.alloc(types.Rule, 1000);
    const steps = try mem.alloc(types.RequestRule, mixed.len);
    for (mixed, steps, 0..) |*rule, *step, i| {
        step.* = .{ .match = .{ .qname = .{ .full = names[i..][0..1], .suffix = names[1000 + i ..][0..1] } }, .actions = reject };
        rule.* = .{ .name = names[i], .request = steps[i..][0..1] };
    }
    var mixed_engine = try wiz.rules.RuleEngine.init(mixed, null, a);
    defer mixed_engine.deinit();
    try timed(report, "rules", Scale.mixed_last, .{ .engine = &mixed_engine, .name = names[1999], .expected = @as(?usize, 999) });
    const Prefix = wiz.wire.ip_prefix.IpPrefix;
    const prefixes = try mem.alloc(Prefix, 1000);
    for (prefixes, 0..) |*prefix, i| prefix.* = .{ .network = .{ .ip4 = .{ 10, @intCast(i / 256), @intCast(i % 256), 0 } }, .prefix_bits = 32 };
    inline for (.{ Scale.inline_4, Scale.inline_16, Scale.inline_64, Scale.inline_1k }, .{ 4, 16, 64, 1000 }) |task, n| {
        const config = &[_]types.Rule{.{ .name = "addr", .request = &.{.{ .match = .{ .source_addr = .{ .addrs = prefixes[0..n] } }, .actions = reject }} }};
        if (n == 1000) try timed(report, "rules", Scale.build_inline, config);
        var engine = try wiz.rules.RuleEngine.init(config, null, a);
        defer engine.deinit();
        const addr = try wiz.platform.compat.dns_resolve.parseIpLiteral(try mem.print("10.{d}.{d}.0", .{ (n - 1) / 256, (n - 1) % 256 }), 0);
        try timed(report, "rules", task, .{ .engine = &engine, .addr = addr });
    }

    const repeated: [16][]const u8 = @splat(resources[0]);
    inline for (.{ Scale.resource_single, Scale.resource_repeat, Scale.resource_many }, .{ resources[0..1], &repeated, &resources }) |task, refs| {
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "resource", .request = &.{.{ .match = .{ .qname = .{ .resource = refs } }, .actions = reject }} }}, &manager, a);
        defer engine.deinit();
        try timed(report, "rules", task, .{ .engine = &engine, .manager = &manager });
    }
    inline for (.{ Scale.marks_4, Scale.marks_256, Scale.marks_metrics }, .{ 4, 256, 256 }) |task, n| {
        const chain = try mem.alloc(types.Rule, n + 1);
        const requests = try mem.alloc(types.RequestRule, n + 1);
        const actions = try mem.alloc(types.Action, n + 1);
        for (chain, requests, actions, 0..) |*rule, *step, *action, i| {
            action.* = if (i == n) .{ .reject = .{ .drop = true } } else .{ .@"continue" = .{ .mark = names[i] } };
            step.* = .{ .match = if (i == 0) .{ .exists = .{ .mark = false } } else .{ .mark = names[i - 1] }, .actions = actions[i..][0..1] };
            rule.* = .{ .name = names[i], .request = requests[i..][0..1] };
        }
        var engine = try wiz.rules.RuleEngine.init(chain, null, a);
        defer engine.deinit();
        const registry = wiz.observability.metrics_registry;
        const collector = try wiz.observability.metrics.MetricsCollector.init(std.testing.io, a, &.{}, chain, &.{});
        defer collector.deinit();
        if (task == .marks_metrics) registry.attachMetricsCollector(collector);
        defer if (task == .marks_metrics) registry.clearMetricsCollector(collector);
        try timed(report, "rules", task, .{ .engine = &engine, .last = n });
    }
    inline for (.{ Scale.mixed_regex_hit, Scale.mixed_regex_miss }, .{ 9999, 10000 }) |task, pos| {
        const matcher = types.DomainMatcher{ .full = names[0..10000], .regex = &.{"^other$"} };
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "regex", .request = &.{.{ .match = .{ .qname = matcher }, .actions = reject }} }}, null, a);
        defer engine.deinit();
        try timed(report, "rules", task, .{ .engine = &engine, .name = names[pos], .expected = if (pos == 9999) @as(?usize, 0) else null });
    }
    inline for (.{ Scale.full_100x100, Scale.full_10000x1 }, .{ 100, 10000 }) |task, n| {
        const rules = try mem.alloc(types.Rule, n);
        const requests = try mem.alloc(types.RequestRule, n);
        const width = 10000 / n;
        for (rules, requests, 0..) |*rule, *step, i| {
            step.* = .{ .match = .{ .qname = .{ .full = names[i * width ..][0..width] } }, .actions = reject };
            rule.* = .{ .name = names[i], .request = requests[i..][0..1] };
        }
        var engine = try wiz.rules.RuleEngine.init(rules, null, a);
        defer engine.deinit();
        try timed(report, "rules", task, .{ .engine = &engine, .name = names[9999], .expected = @as(?usize, n - 1) });
    }

    try timed(report, "rules", .build_full_10k, &[_]types.Rule{.{ .name = "large", .request = &.{.{ .match = .{ .qname = .{ .full = names[0..10000] } }, .actions = reject }} }});
    {
        const rules = try mem.alloc(types.Rule, 10000);
        for (rules, 0..) |*rule, i| rule.* = .{ .name = names[i], .request = &.{.{ .match = .{ .qtype = &.{"A"} }, .actions = reject }} };
        var engine = try wiz.rules.RuleEngine.init(rules, null, a);
        defer engine.deinit();
        try timed(report, "rules", .resume_10k, &engine);
        try timed(report, "rules", .normalized_resume, &engine);
    }
    {
        var domain: [130]u8 = @splat('a');
        for (0..63) |i| domain[2 * i + 1] = '.';
        @memcpy(domain[126..], "test");
        var suffixes: [64][]const u8 = undefined;
        var rules: [64]types.Rule = undefined;
        var overlap_steps: [64]types.RequestRule = undefined;
        for (&suffixes, &rules, &overlap_steps, 0..) |*suffix, *rule, *step, i| {
            suffix.* = domain[i * 2 ..];
            step.* = .{ .match = .{ .qname = .{ .suffix = suffixes[i..][0..1] } }, .actions = if (i == 63) reject else &.{.{ .@"continue" = .{} }} };
            rule.* = .{ .name = names[i], .request = overlap_steps[i..][0..1] };
        }
        var engine = try wiz.rules.RuleEngine.init(&rules, null, a);
        defer engine.deinit();
        try timed(report, "rules", .overlap_64, .{ .engine = &engine, .name = &domain, .expected = @as(?usize, 63) });
    }
    inline for (.{ Scale.time_same, Scale.time_mixed }) |task| {
        var ranges: [64]types.TimeRange = undefined;
        for (&ranges, 0..) |*range, i| range.* = .{
            .start_minutes = 1380,
            .end_minutes = 60,
            .date_range = .{ .start_date = 19700101, .end_date = 19700101 },
            .timezone = .{ .fixed = if (task == .time_same or i % 2 == 0) 0 else 3600 },
        };
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "time", .request = &.{.{ .match = .{ .time_range = &ranges }, .actions = reject }} }}, null, a);
        defer engine.deinit();
        try timed(report, "rules", task, .{ .engine = &engine, .name = names[0], .expected = @as(?usize, null) });
    }
    var sample = try wiz.internals.resources.format.build_data.fromContent(a, @import("../support/srs_samples.zig").samples[1], .sing_box);
    defer sample.data.deinit();
    inline for (.{ Scale.srs_suffix, Scale.srs_escaped }) |task| try timed(report, "resources", task, &sample.data);
    const dns = wiz.wire.dns;
    const query = try @import("../support/dns/dns_helpers.zig").buildDnsQuery(mem, 123, names[0], 1);
    {
        const opts = @import("../support/cache_options.zig").make(128, 1024 * 1024);
        const packet_cache = try wiz.cache.PacketCache.init(a, opts);
        defer packet_cache.deinit();
        const response_cache = try wiz.cache.ResponseCache.init(a, opts);
        defer response_cache.deinit();
        var server = wiz.upstream.Server{ .name = "bench", .allocator = a, .resolver = undefined };
        var dispatcher = wiz.query.Dispatcher{ .upstream = .{ .server = &server }, .allocator = a, .refresh_queue = try wiz.query.RefreshQueue.init(std.testing.io, a, 1, 1) };
        defer dispatcher.refresh_queue.deinit();
        const padded = try std.mem.concat(mem, u8, &.{ query, &[_]u8{ 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 5, 0, 12, 0, 1, 0 } });
        padded[11] = 1;
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "padding", .request = &.{.{ .match = .{ .exists = .{ .edns = .{ .fields = .{ .padding = true } } } }, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
        defer engine.deinit();
        dispatcher.rules_engine = &engine;
        try timed(report, "rules", .edns_fields, .{ .dispatcher = &dispatcher, .packet = padded });
        dispatcher.rules_engine = null;
        dispatcher.packet_cache = packet_cache;
        dispatcher.response_cache = response_cache;
        try timed(report, "rules", .dual_cache_miss, .{ .dispatcher = &dispatcher, .packet = padded });
        padded[14] = '.';
        try timed(report, "rules", .escaped_cache_miss, .{ .dispatcher = &dispatcher, .packet = padded });
    }
    inline for (.{ Scale.rr_single, Scale.rr_many }, .{ 1, 32 }) |task, n| {
        const ips: [n][]const u8 = @splat("192.0.2.1");
        const answer = try dns.buildHostsResponseWithOptions(query, &ips, 1, .{}, 600, mem);
        const header = try dns.parseHeader(answer);
        if (header.ancount != n) return error.InvalidRecordCount;
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "response", .response = &.{.{ .match = .{ .answer = .{ .type = &.{"A"} } }, .actions = reject }} }}, null, a);
        defer engine.deinit();
        try timed(report, "rules", task, .{ .engine = &engine, .answer = answer, .header = header });
        if (n == 32) try timed(report, "rules", .validated_rr_many, .{ .engine = &engine, .answer = answer, .header = header, .layout = (try dns.response_validation.inspect(answer, null)).layout });
    }

    // Keep additional resource fixtures out of the shared lookup benchmarks.
    var escaped_manager = try wiz.resources.ResourceManager.init(std.testing.io, a, null);
    defer escaped_manager.deinit();
    const escaped = "a\\.b.example";
    inline for (.{ .zone_file, .hosts, .adguard }, .{ "a\\046b.example. 60 IN A 192.0.2.1", "192.0.2.1 a\\046b.example", "||*.a\\.b.example^" }) |format, line| {
        try escaped_manager.addResource(.{ .name = @tagName(format), .type = .@"inline", .format = format, .source = .{ .@"inline" = .{ .data = &.{line} } } });
    }
    escaped_manager.freeze();
    inline for (.{ Scale.zone_escaped, Scale.hosts_escaped, Scale.adguard_escaped }, .{ "zone_file", "hosts", "adguard" }) |task, resource| {
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "escaped", .request = &.{.{ .match = .{ .qname = .{ .resource = &.{resource} } }, .actions = reject }} }}, &escaped_manager, a);
        defer engine.deinit();
        try timed(report, "resources", task, .{ .engine = &engine, .manager = &escaped_manager, .name = if (task == .adguard_escaped) "sub." ++ escaped else escaped });
    }

    var long_buf: [wiz.wire.dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const label = try wiz.wire.dns.name.writeLabel(&long_buf, &@as([63]u8, @splat(255)));
    const long_suffix = try mem.print("{s}.test", .{long_buf[0..label]});
    const long_name = try mem.print("x.{s}", .{long_suffix});
    inline for (.{ Scale.long_full_miss_100k, Scale.long_suffix_hit }) |task| {
        const matcher: types.DomainMatcher = if (task == .long_full_miss_100k) .{ .full = names } else .{ .suffix = &.{long_suffix} };
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "long", .request = &.{.{ .match = .{ .qname = matcher }, .actions = reject }} }}, null, a);
        defer engine.deinit();
        try timed(report, "rules", task, .{ .engine = &engine, .name = long_name, .expected = if (task == .long_full_miss_100k) @as(?usize, null) else @as(?usize, 0) });
    }
}
