// Request candidate merge ordering, duplicates and continuation boundaries.
const std = @import("std");
const ti = @import("wizdns").internals;
const ref_eval = @import("../../support/rules/reference_eval.zig");

test "rules: candidate merge preserves order and resets active slots between queries" {
    const types = @import("wizdns").config.types;
    const actions = &[_]types.Action{.{ .@"continue" = .{} }};
    const stop = &[_]types.Action{.{ .reject = .{ .drop = true } }};
    const rules = [_]types.Rule{
        .{ .name = "fallback", .request = &.{.{ .match = .{ .mark = "m" }, .actions = actions }} },
        .{ .name = "suffix", .request = &.{
            .{ .match = .{ .qname = .{ .suffix = &.{ "test", ".test", "a.test" } } }, .actions = actions },
            .{ .match = .{ .qtype = &.{"A"} }, .actions = stop },
        } },
        .{ .name = "listener", .request = &.{.{ .match = .{ .listener = &.{"udp"} }, .actions = stop }} },
    };
    var engine = try @import("wizdns").rules.RuleEngine.init(&rules, null, std.testing.allocator);
    defer engine.deinit();
    const context = ti.rules.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .listener_name = "udp",
    };
    var marks: ti.rules.request_match.MarkList = .empty;
    defer marks.deinit(std.testing.allocator);
    try marks.put(std.testing.allocator, "m", {});
    var ctx_with_mark = context;
    ctx_with_mark.marks = &marks;
    const result = try engine.evaluateRequest(&ctx_with_mark);
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(?usize, 2), result.matched_rule_index);

    var all = engine.request_index.candidates(&ctx_with_mark, 0);
    for (0..4) |order| {
        const candidate = all.next() orelse return error.MissingCandidate;
        try std.testing.expectEqual(@as(u32, @intCast(order)), candidate.step_flat_index);
    }
    try std.testing.expect(all.next() == null);

    var continued = engine.request_index.candidates(&context, 1);
    try std.testing.expectEqual(@as(u32, 1), continued.next().?.step_flat_index);
    continued.skipRule(1);
    try std.testing.expectEqual(@as(u32, 3), continued.next().?.step_flat_index);
    try std.testing.expect(continued.next() == null);

    try std.testing.expect(engine.request_index.populateCandidates(&all, &ctx_with_mark, 0));
    try std.testing.expectEqual(0, all.next().?.step_flat_index);
    try std.testing.expect(engine.request_index.populateCandidates(&all, &.{}, 0));
    try std.testing.expect(all.next() == null);
    var empty = engine.request_index.candidates(&context, rules.len);
    try std.testing.expect(empty.next() == null);
}

test "rules: uppercase detection agrees with ASCII across block boundaries" {
    const hasUpper = @import("wizdns").wire.dns.name.hasUpperAscii;
    var buf: [66]u8 = @splat('a');
    for (0..buf.len) |len| {
        const value = buf[1..][0..len];
        try std.testing.expect(!hasUpper(value));
        for (value) |*byte| {
            for (0..256) |n| {
                byte.* = @intCast(n);
                try std.testing.expectEqual(std.ascii.isUpper(byte.*), hasUpper(value));
            }
            byte.* = 'a';
        }
    }
}

fn checkMixedIndex(allocator: std.mem.Allocator) !void {
    const types = @import("wizdns").config.types;
    const reject = &[_]types.Action{.{ .reject = .{ .drop = true } }};
    const rules = [_]types.Rule{
        .{ .name = "mixed", .request = &.{.{
            .match = .{ .qname = .{ .full = &.{ "other.test", "OTHER.TEST.", "2.test", "3.test", "4.test", "5.test", "6.test" }, .suffix = &.{"Example.Test."} } },
            .actions = reject,
        }} },
        .{ .name = "exact", .request = &.{.{
            .match = .{ .qname = .{ .full = &.{ "A.Example.Test.", "a.example.test", "other.test", "7.test", "8.test", "9.test" } } },
            .actions = &.{.{ .forward = .{ .upstream = "primary" } }},
        }} },
    };
    var engine = try @import("wizdns").rules.RuleEngine.init(&rules, null, allocator);
    defer engine.deinit();
    try std.testing.expectEqual(10, engine.request_index.qname_full.count());
    const context = ti.rules.request_match.RequestMatchContext{ .query_domain_lower = "a.example.test." };
    const first = try engine.evaluateRequest(&context);
    try std.testing.expectEqual(@as(?usize, 0), first.matched_rule_index);
    const next = try engine.evaluateRequestFromIndex(&context, 1);
    try std.testing.expectEqual(@as(?usize, 1), next.matched_rule_index);
    try std.testing.expectEqual(@as(?u32, 0), next.forward_target_index);
}

test "rules: mixed predicates keep suffix matches and index construction rolls back on allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkMixedIndex, .{});
}

test "rules: ordered reference agrees with indexed leaves, nested predicates and start positions" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const mem = std.testing.allocator;
    const reject = &[_]types.Action{.{ .reject = .{ .rcode = "NXDOMAIN" } }};
    const name: types.RequestMatch = .{ .qname = .{ .full = &.{ "a.test", "A.TEST.", "." }, .suffix = &.{ ".test", "a.test" } } };
    const exact: types.RequestMatch = .{ .qname = .{ .full = &.{"test"} } };
    const qtype: types.RequestMatch = .{ .qtype = &.{ "A", "TYPE65000" } };
    const nested: types.RequestMatch = .{ .@"and" = &.{ exact, .{ .qtype = &.{"A"} } } };
    const rules = [_]types.Rule{
        .{ .name = "and", .request = &.{.{ .match = .{ .@"and" = &.{ qtype, nested } }, .actions = reject }} },
        .{ .name = "mixed", .request = &.{.{ .match = name, .actions = reject }} },
        .{ .name = "alternatives", .request = &.{.{ .match = .{ .@"or" = &.{ exact, .{ .@"or" = &.{ name, exact } } } }, .actions = reject }} },
        .{ .name = "nested", .request = &.{.{ .match = .{ .@"or" = &.{ exact, .{ .not = &qtype } } }, .actions = reject }} },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, mem);
    defer engine.deinit();
    var longest: [253]u8 = @splat('a');
    for (0..126) |i| longest[i * 2 + 1] = '.';
    const names = [_][]const u8{ "a.test", "other.test.", "test", "TEST.", ".", "absent", "a.b.test", &longest };
    var random = std.Random.DefaultPrng.init(0x57d05);
    for (0..512) |_| {
        const value = names[random.random().uintLessThan(usize, names.len)];
        const start = random.random().uintLessThan(usize, rules.len + 1);
        const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain = value, .query_domain_lower = if (random.random().boolean()) value else null, .query_type = ([_]u16{ 1, 28, 65000 })[random.random().uintLessThan(usize, 3)] };
        var expected: ?usize = null;
        for (rules[start..], start..) |rule, i| {
            if (try ref_eval.evaluateRequestMatch(&rule.request.?[0].match, &ctx, mem)) {
                expected = i;
                break;
            }
        }
        const result = try engine.evaluateRequestFromIndex(&ctx, start);
        defer result.deinit(mem);
        errdefer std.debug.print("seed=0x57d05 name={s} type={?d} start={d}\n", .{ value, ctx.query_type, start });
        try std.testing.expectEqual(expected, result.matched_rule_index);
        if (expected != null) try std.testing.expectEqual(@as(u8, 3), result.action.reject_rcode) else try std.testing.expect(result.action == .forward);
    }
    var indexed = engine.request_index.candidates(&.{ .query_domain_lower = "a.test" }, 1);
    const first = indexed.next().?;
    try std.testing.expectEqual(@as(u32, 1), first.rule_index);
    try std.testing.expectEqual(engine.predicates.request_steps.items[first.step_flat_index].root_node, first.proven_node);
    try std.testing.expectEqual(@as(u32, 2), indexed.next().?.rule_index);
    try std.testing.expectEqual(@as(u32, 3), indexed.next().?.rule_index);
    var raw = engine.request_index.candidates(&.{ .query_domain = "A.TEST" }, 1);
    try std.testing.expectEqual(std.math.maxInt(u32), raw.next().?.proven_node);
}

test "rules: a mixed gate cannot hide a preceding regex failure or defeat OR short circuit" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const mem = std.testing.allocator;
    const subject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";
    const hit: types.RequestMatch = .{ .qname = .{ .full = &.{subject} } };
    const fail: types.RequestMatch = .{ .qname = .{ .regex = &.{"(*LIMIT_MATCH=1)(*NO_START_OPT)(a+)+$"} } };
    const miss: types.RequestMatch = .{ .qname = .{ .full = &.{"other"}, .suffix = &.{"test"} } };
    const reject = &[_]types.Action{.{ .reject = .{ .drop = true } }};
    var engine = try wiz.rules.RuleEngine.init(&.{
        .{ .name = "short", .request = &.{.{ .match = .{ .@"or" = &.{ hit, fail } }, .actions = reject }} },
        .{ .name = "mixed", .request = &.{.{ .match = .{ .@"and" = &.{ fail, miss } }, .actions = reject }} },
        .{ .name = "exact", .request = &.{.{ .match = .{ .@"and" = &.{ fail, hit } }, .actions = reject }} },
    }, null, mem);
    defer engine.deinit();
    const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain_lower = subject };
    const result = try engine.evaluateRequest(&ctx);
    defer result.deinit(mem);
    try std.testing.expect(result.action == .reject_drop);
    for (1..3) |start| try std.testing.expectError(error.RegexMatchFailed, engine.evaluateRequestFromIndex(&ctx, start));
}

fn checkPredicates(mem: std.mem.Allocator) !void {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const Prefix = wiz.wire.ip_prefix.IpPrefix;
    var prefixes: [18]Prefix = @splat(try Prefix.parse("192.0.2.0/32"));
    prefixes[1] = try Prefix.parse("192.0.2.1/32");
    prefixes[2] = try Prefix.parse("255.255.255.255/32");
    prefixes[3] = try Prefix.parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128");
    prefixes[4] = try Prefix.parse("::/0");
    const actions = &[_]types.Action{.{ .reject = .{ .rcode = "REFUSED" } }};
    const request_match = types.RequestMatch{ .@"and" = &.{
        .{ .qtype = &.{"A"} },
        .{ .rcode = &.{"NOERROR"} },
        .{ .qname = .{ .regex = &.{ "test", "test" } } },
        .{ .time_range = &.{
            .{ .start_minutes = 0, .end_minutes = 1439, .timezone = .{ .fixed = 0 } },
            .{ .start_minutes = 0, .end_minutes = 1439, .timezone = .{ .fixed = 3600 } },
        } },
    } };
    const response_match = types.ResponseMatch{ .@"or" = &.{
        .{ .exists = .{ .edns = .{ .fields = .{ .cookie = true } } } },
        .{ .answer = .{ .type = &.{"AAAA"}, .rdata = .{ .addr = .{ .addrs = prefixes[0..16] } } } },
    } };
    const rules = [_]types.Rule{
        .{ .name = "ip", .request = &.{.{ .match = .{ .source_addr = .{ .addrs = &prefixes } }, .actions = actions }} },
        .{
            .name = "other",
            .request = &.{.{ .match = request_match, .actions = &.{.{ .modify = .{ .set = .{ .edns = .{ .ecs = "192.0.2.1/24" } } } }} }},
            .response = &.{.{ .match = response_match, .actions = actions }},
        },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, mem);
    defer engine.deinit();
    try std.testing.expect(engine.predicates.vary_by_source);
    const ip_node = engine.predicates.request_steps.items[0].root_node;
    const addr_idx = engine.predicates.request_nodes.items[ip_node].source_addr;
    const split = engine.predicates.addr_matchers.items[addr_idx].split_ranges.?;
    try std.testing.expectEqual(@as(usize, 2), split.v4.len);
    try std.testing.expectEqual(@as(usize, 1), split.v6.len);
    for ([_][]const u8{ "192.0.2.0", "192.0.2.1", "192.0.2.2", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }) |ip| {
        const ctx = ti.rules.request_match.RequestMatchContext{ .source_addr = try wiz.platform.compat.dns_resolve.parseIpLiteral(ip, 0) };
        const expected = try ref_eval.evaluateRequestMatch(&rules[0].request.?[0].match, &ctx, mem);
        const result = try engine.evaluateRequest(&ctx);
        defer result.deinit(mem);
        try std.testing.expectEqual(expected, result.matched_rule_index == 0);
    }
}

test "rules: compiled dual stack ranges and predicate ownership survive every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkPredicates, .{});
}

fn checkMixedDomains(allocator: std.mem.Allocator) !void {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    var values: [66][]const u8 = @splat("unused.test");
    values[0] = "FiRsT.Example.";
    values[32] = "middle.example";
    values[63] = ".only.test";
    values[64] = "last.example.";
    values[65] = ".";
    const actions = &[_]types.Action{.{ .reject = .{ .drop = true } }};
    const full = types.RequestMatch{ .qname = .{ .full = values[0..65], .keyword = &.{"needle"} } };
    const suffix = types.RequestMatch{ .qname = .{ .suffix = &values, .prefix = &.{"prefix"} } };
    const rules = [_]types.Rule{
        .{ .name = "full", .request = &.{.{ .match = full, .actions = actions }} },
        .{ .name = "suffix", .request = &.{.{ .match = suffix, .actions = actions }} },
        .{ .name = "regex", .request = &.{.{ .match = .{ .qname = .{ .full = &values, .regex = &.{"^fallback$"} } }, .actions = actions }} },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, allocator);
    defer engine.deinit();
    try std.testing.expectEqual(@as(usize, 3), engine.predicates.owned_domain_sets.items.len);
    for ([_][]const u8{ "FIRST.EXAMPLE.", "middle.example", "last.example", ".", "only.test", "a.only.test", "badonly.test", "a.last.example", "prefix.example", "a.needle.test", "absent" }) |domain| {
        const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain = domain };
        for (rules[0..2], 0..) |rule, i| {
            const expect = try ref_eval.evaluateRequestMatch(&rule.request.?[0].match, &ctx, allocator);
            const result = try engine.evaluateRequestFromIndex(&ctx, i);
            defer result.deinit(allocator);
            try std.testing.expectEqual(expect, result.matched_rule_index == i);
        }
    }
    const fallback = try engine.evaluateRequest(&.{ .query_domain_lower = "fallback" });
    defer fallback.deinit(allocator);
    try std.testing.expectEqual(@as(?usize, 2), fallback.matched_rule_index);
}

test "rules: sorted alternatives preserve domain semantics and regex reachability across allocation failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkMixedDomains, .{});
}

test "rules: sole QTYPE resumes across gaps and repeated steps after engine construction" {
    const wiz = @import("wizdns");
    const a = std.testing.allocator;
    const step = wiz.config.types.RequestRule{
        .match = .{ .qtype = &.{ "A", "TYPE1" } },
        .actions = &.{.{ .reject = .{ .drop = true } }},
    };
    const rules = [_]wiz.config.types.Rule{
        .{ .name = "first", .request = &.{step} },
        .{ .name = "gap" },
        .{ .name = "repeated", .request = &.{ step, step } },
        .{ .name = "last", .request = &.{step} },
    };
    for ([_]usize{ 1, rules.len }) |n| {
        var engine = try wiz.rules.RuleEngine.init(rules[0..n], null, a);
        defer engine.deinit();
        try std.testing.expect(engine.request_index.sole_qtype != null);
        for ([_]?u16{ null, 28, 1 }) |qt| {
            for (0..n + 1) |start| {
                const result = try engine.evaluateNormalizedRequestFromIndex(&.{ .query_type = qt }, start);
                defer result.deinit(a);
                const expected: ?usize = if (qt != 1 or start >= n) null else if (start == 1) 2 else start;
                try std.testing.expectEqual(expected, result.matched_rule_index);
            }
        }
    }
    const dense: [4]wiz.config.types.Rule = @splat(rules[0]);
    var engine = try wiz.rules.RuleEngine.init(&dense, null, a);
    defer engine.deinit();
    for (0..dense.len + 1) |start| {
        var list = engine.request_index.candidates(&.{ .query_type = 1 }, start);
        for (start..dense.len) |i| try std.testing.expectEqual(i, list.next().?.rule_index);
        try std.testing.expect(list.next() == null);
    }
}

test "rules: continuation jumps past duplicate keys and removes exhausted lists" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const actions = &[_]types.Action{.{ .@"continue" = .{} }};
    const step = types.RequestRule{ .match = .{ .qtype = &.{ "A", "TYPE1", "A" } }, .actions = actions };
    var rules: [128]types.Rule = undefined;
    for (&rules) |*rule| rule.* = .{ .name = "same", .request = &.{ step, step } };
    // Grow the type index after the shared A bucket has already been populated.
    rules[99].request = &.{ step, .{ .match = .{ .qtype = &.{
        "A", "NS", "CNAME", "SOA", "PTR", "MX", "TXT", "AAAA", "SRV", "TYPE65000",
    } }, .actions = actions } };
    {
        var types_only = try wiz.rules.RuleEngine.init(&rules, null, std.testing.allocator);
        defer types_only.deinit();
        try std.testing.expect(types_only.request_index.qtype_only);
        var resumed = types_only.request_index.candidates(&.{ .query_type = 1 }, 99);
        try std.testing.expectEqual(198, resumed.next().?.step_flat_index);
        try std.testing.expectEqual(199, resumed.next().?.step_flat_index);
        var exhausted = types_only.request_index.candidates(&.{ .query_type = 65000 }, 100);
        try std.testing.expect(exhausted.next() == null);
        var missing = types_only.request_index.candidates(&.{}, 0);
        try std.testing.expect(missing.next() == null);
    }
    rules[100].request = &.{
        .{ .match = .{ .qname = .{ .full = &.{ "a.test", "A.TEST.", "a.test" }, .suffix = &.{ "test", ".test" } } }, .actions = actions },
        step,
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, std.testing.allocator);
    defer engine.deinit();
    try std.testing.expect(engine.request_index.qname_full.get("a.test").? == .single);
    try std.testing.expect(!engine.request_index.qtype_only);
    var rare = engine.request_index.candidates(&.{ .query_type = 65000 }, 0);
    try std.testing.expectEqual(99, rare.next().?.rule_index);
    try std.testing.expect(rare.next() == null);
    try std.testing.expectEqual(255, engine.request_index.shared_lists.items[engine.request_index.qtype.get(1).?.multiple].items.len);
    var list = engine.request_index.candidates(&.{ .query_domain_lower = "a.test", .query_type = 1 }, 100);
    try std.testing.expectEqual(4, list.count);
    try std.testing.expectEqual(200, list.next().?.step_flat_index);
    try std.testing.expectEqual(1, list.count);
    list.skipRule(100);
    try std.testing.expectEqual(202, list.next().?.step_flat_index);
    list.skipRule(126);
    try std.testing.expectEqual(254, list.next().?.step_flat_index);
    try std.testing.expectEqual(255, list.next().?.step_flat_index);
    try std.testing.expect(list.next() == null);
}

test "rules: ordered reference preserves continue trace and terminal action at every start" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const matcher = ti.rules.request_match;
    const a = std.testing.allocator;
    const first = types.RequestMatch{ .qname = .{ .full = &.{ "a.test", "A.test." }, .suffix = &.{ "test", ".test" } } };
    const qtype = types.RequestMatch{ .qtype = &.{ "A", "AAAA" } };
    const rules = [_]types.Rule{
        .{ .name = "first", .request = &.{
            .{ .match = first, .actions = &.{.{ .@"continue" = .{ .mark = "first" } }} },
            .{ .match = qtype, .actions = &.{.{ .@"continue" = .{ .mark = "other" } }} },
        } },
        .{ .name = "second", .request = &.{
            .{ .match = .{ .@"and" = &.{ .{ .mark = "first" }, qtype } }, .actions = &.{.{ .@"continue" = .{ .mark = "second" } }} },
            .{ .match = .{ .@"or" = &.{ first, first } }, .actions = &.{.{ .@"continue" = .{ .mark = "alternative" } }} },
        } },
        .{ .name = "route", .request = &.{
            .{ .match = .{ .mark = "second" }, .actions = &.{.{ .forward = .{ .upstream = "primary" } }} },
            .{ .match = .{ .mark = "alternative" }, .actions = &.{.{ .reject = .{ .drop = true } }} },
        } },
        .{ .name = "final", .request = &.{.{ .match = .{ .exists = .{ .mark = true } }, .actions = &.{.{ .reject = .{ .rcode = "NXDOMAIN" } }} }} },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, a);
    defer engine.deinit();
    for ([_][]const u8{ "a.test", "sub.test", "other" }) |name| {
        for ([_]u16{ 1, 28, 16 }) |qt| {
            for (0..rules.len + 1) |start| {
                var trace: matcher.MarkList = .empty;
                defer trace.deinit(a);
                var ctx = matcher.RequestMatchContext{ .query_domain_lower = name, .query_type = qt, .marks = &trace };
                var terminal: ?types.Action = null;
                var expected: ?usize = null;
                outer: for (rules[start..], start..) |rule, idx| {
                    for (rule.request.?) |*step| {
                        if (!try ref_eval.evaluateRequestMatch(&step.match, &ctx, a)) continue;
                        const action = step.actions[0];
                        if (action == .@"continue") {
                            try trace.put(a, action.@"continue".mark.?, {});
                            continue :outer;
                        }
                        expected = idx;
                        terminal = action;
                        break :outer;
                    }
                }
                var marks: matcher.MarkList = .empty;
                defer marks.deinit(a);
                ctx.marks = &marks;
                const result = try engine.evaluateRequestFromIndex(&ctx, start);
                defer result.deinit(a);
                errdefer std.debug.print("name={s} type={d} start={d}\n", .{ name, qt, start });
                try std.testing.expectEqual(expected, result.matched_rule_index);
                try std.testing.expectEqual(trace.count(), marks.count());
                for (trace.keys(), marks.keys()) |want, got| try std.testing.expectEqualStrings(want, got);
                if (terminal) |action| switch (action) {
                    .forward => |fwd| try std.testing.expectEqualStrings(fwd.upstream, result.action.forward.named),
                    .reject => |rej| if (rej.drop orelse false) try std.testing.expect(result.action == .reject_drop) else try std.testing.expectEqual(3, result.action.reject_rcode),
                    else => unreachable,
                } else try std.testing.expect(result.action.forward == .default);
            }
        }
    }
}

test "rules: safe AND promotes mixed qname gate and mark gate skips unmatched rules" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const matcher = ti.rules.request_match;
    const a = std.testing.allocator;
    const reject = &[_]types.Action{.{ .reject = .{ .drop = true } }};
    const mixed_qname: types.RequestMatch = .{ .qname = .{ .full = &.{"exact.test"}, .suffix = &.{"sub.test"} } };
    const rules = [_]types.Rule{
        .{ .name = "safe_and", .request = &.{.{ .match = .{ .@"and" = &.{ .{ .qtype = &.{"A"} }, mixed_qname } }, .actions = reject }} },
        .{ .name = "mark_start", .request = &.{.{ .match = .{ .qtype = &.{"AAAA"} }, .actions = &.{.{ .@"continue" = .{ .mark = "m1" } }} }} },
        .{ .name = "mark_next", .request = &.{.{ .match = .{ .mark = "m1" }, .actions = &.{.{ .@"continue" = .{ .mark = "m2" } }} }} },
        .{ .name = "mark_end", .request = &.{.{ .match = .{ .mark = "m2" }, .actions = reject }} },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, a);
    defer engine.deinit();

    // Safe AND uses mixed qname as gate instead of falling back to qtype.
    try std.testing.expect(engine.request_index.qname_full.contains("exact.test"));
    try std.testing.expect(engine.request_index.qname_suffix.contains("sub.test"));
    try std.testing.expect(!engine.request_index.has_dotted_suffix and engine.request_index.has_bare_suffix);
    try std.testing.expect(engine.request_index.qtype.get(1) == null);
    try std.testing.expectEqual(@as(usize, 2), engine.request_index.mark_fallback.items.len);
    try std.testing.expect(!engine.request_index.domain_only);

    const hit_full = try engine.evaluateRequest(&.{ .query_domain_lower = "exact.test", .query_type = 1 });
    defer hit_full.deinit(a);
    try std.testing.expectEqual(@as(?usize, 0), hit_full.matched_rule_index);

    const hit_suffix = try engine.evaluateRequest(&.{ .query_domain_lower = "a.sub.test", .query_type = 1 });
    defer hit_suffix.deinit(a);
    try std.testing.expectEqual(@as(?usize, 0), hit_suffix.matched_rule_index);

    const miss_qtype = try engine.evaluateRequest(&.{ .query_domain_lower = "a.sub.test", .query_type = 16 });
    defer miss_qtype.deinit(a);
    try std.testing.expectEqual(@as(?usize, null), miss_qtype.matched_rule_index);

    var marks: matcher.MarkList = .empty;
    defer marks.deinit(a);
    const mark_chain = try engine.evaluateRequest(&.{ .query_domain_lower = "other.test", .query_type = 28, .marks = &marks });
    defer mark_chain.deinit(a);
    try std.testing.expectEqual(@as(?usize, 3), mark_chain.matched_rule_index);
    try std.testing.expect(marks.contains("m1") and marks.contains("m2"));
}

test "rules: every AND gate respects earlier failures and short circuit across nesting" {
    const wiz = @import("wizdns");
    const Match = wiz.config.types.RequestMatch;
    const mem = std.testing.allocator;
    const subject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";
    const fail: Match = .{ .qname = .{ .regex = &.{"(*LIMIT_MATCH=1)(*NO_START_OPT)(a+)+$"} } };
    const hit: Match = .{ .qtype = &.{"A"} };
    const misses = [_]Match{
        .{ .mark = "absent" },
        .{ .qtype = &.{"AAAA"} },
        .{ .listener = &.{"other"} },
        .{ .qname = .{ .full = &.{"other"} } },
        .{ .qname = .{ .suffix = &.{"test"} } },
        .{ .qname = .{ .full = &.{"other"}, .suffix = &.{"test"} } },
    };
    var marks: ti.rules.request_match.MarkList = .empty;
    defer marks.deinit(mem);
    const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain_lower = subject, .query_type = 1, .listener_name = "udp", .marks = &marks };
    for (misses) |miss| {
        const cases = [_]Match{
            .{ .@"and" = &.{ fail, miss } },
            .{ .@"and" = &.{ .{ .@"and" = &.{ hit, fail } }, miss } },
            .{ .@"and" = &.{ fail, .{ .@"and" = &.{ hit, miss } } } },
            .{ .@"and" = &.{ .{ .@"or" = &.{ miss, fail } }, miss } },
            .{ .@"and" = &.{ .{ .not = &fail }, miss } },
            .{ .@"and" = &.{ miss, fail } },
        };
        for (&cases, 0..) |*m, i| {
            var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "gate", .request = &.{.{ .match = m.*, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, mem);
            defer engine.deinit();
            if (i + 1 == cases.len) {
                try std.testing.expect(!try ref_eval.evaluateRequestMatch(m, &ctx, mem));
                const result = try engine.evaluateRequest(&ctx);
                defer result.deinit(mem);
                try std.testing.expect(result.matched_rule_index == null);
            } else {
                try std.testing.expectError(error.RegexMatchFailed, ref_eval.evaluateRequestMatch(m, &ctx, mem));
                try std.testing.expectError(error.RegexMatchFailed, engine.evaluateRequest(&ctx));
            }
        }
    }
}

test "rules: noncanonical suffix equality agrees with sequential matching even inside OR" {
    const wiz = @import("wizdns");
    const Match = wiz.config.types.RequestMatch;
    const mem = std.testing.allocator;
    const suffix = Match{ .qname = .{ .suffix = &.{"Example.Test.."} } };
    const alternatives = Match{ .@"or" = &.{ suffix, .{ .qname = .{ .full = &.{"other"} } } } };
    for ([_]Match{ suffix, alternatives }) |match| {
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "suffix", .request = &.{.{ .match = match, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, mem);
        defer engine.deinit();
        for ([_][]const u8{ "example.test", "child.example.test", "example.test.." }) |name| {
            const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain_lower = name };
            const expected = try ref_eval.evaluateRequestMatch(&match, &ctx, mem);
            const result = try engine.evaluateRequest(&ctx);
            defer result.deinit(mem);
            try std.testing.expectEqual(expected, result.action == .reject_drop);
        }
    }
}

test "rules: distinct exact names do not allocate a list per key" {
    const a = std.testing.allocator;
    const buffers = try a.alloc([32]u8, 10000);
    defer a.free(buffers);
    const names = try a.alloc([]const u8, buffers.len);
    defer a.free(names);
    for (names, buffers, 0..) |*name, *buf, i| name.* = try std.fmt.bufPrint(buf, "host{d}.example", .{i});
    var counter = std.testing.FailingAllocator.init(a, .{});
    {
        var engine = try @import("wizdns").rules.RuleEngine.init(&.{.{
            .name = "large",
            .request = &.{.{
                .match = .{ .qname = .{ .full = names } },
                .actions = &.{.{ .reject = .{ .drop = true } }},
            }},
        }}, null, counter.allocator());
        defer engine.deinit();
        try std.testing.expect(counter.allocations < 16);
        try std.testing.expectEqual(names.len, engine.request_index.qname_full.count());
        try std.testing.expect(engine.request_index.domain_only);
        for (names) |name| {
            const result = try engine.evaluateRequest(&.{ .query_domain_lower = name });
            defer result.deinit(counter.allocator());
            try std.testing.expect(result.action == .reject_drop);
        }
    }
    try std.testing.expectEqual(counter.allocated_bytes, counter.freed_bytes);
}

test "rules: suffix length bounds include both ends with bare and dotted keys" {
    const wiz = @import("wizdns");
    const a = std.testing.allocator;
    for ([_][]const []const u8{ &.{"com"}, &.{".com"}, &.{ "com", ".long.example." }, &.{ ".com", "long.example." } }) |suffixes| {
        const match = wiz.config.types.RequestMatch{ .qname = .{ .suffix = suffixes } };
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "suffix", .request = &.{.{ .match = match, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
        defer engine.deinit();
        for ([_][]const u8{ "x", "com", "x.com", "other.com.", "xcom", "long.example", "a.long.example", "long.prefix.long.example", "long.prefix.com", "x..com" }) |name| {
            const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain = name, .query_domain_lower = name };
            const result = try engine.evaluateNormalizedRequestFromIndex(&ctx, null);
            defer result.deinit(a);
            try std.testing.expectEqual(try ref_eval.evaluateRequestMatch(&match, &ctx, a), result.action == .reject_drop);
        }
    }
}

test "rules: exact length filter includes names beyond 253 presentation bytes" {
    const wiz = @import("wizdns");
    const a = std.testing.allocator;
    const label = &@as([63]u8, @splat('a'));
    const longest = label ++ "." ++ label ++ "." ++ label ++ "." ++ &@as([61]u8, @splat('b'));
    const extended = longest ++ "c";
    const match = wiz.config.types.RequestMatch{ .qname = .{ .full = &.{ "AbC.", "length", longest, extended } } };
    var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "full", .request = &.{.{ .match = match, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
    defer engine.deinit();
    try std.testing.expectEqual(4, engine.request_index.full_lengths.count());
    for ([_][]const u8{ "a", "abc", "abc.", "abd", "abcd", "length", longest, longest ++ ".", extended, extended ++ "x" }) |name| {
        const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain = name, .query_domain_lower = name };
        const result = try engine.evaluateNormalizedRequestFromIndex(&ctx, null);
        defer result.deinit(a);
        try std.testing.expectEqual(try ref_eval.evaluateRequestMatch(&match, &ctx, a), result.action == .reject_drop);
    }
}

test "rules: compiled marks interoperate with existing keys and keep insertion order after growth" {
    const wiz = @import("wizdns");
    const allocator = std.testing.allocator;
    var marks: ti.rules.request_match.MarkList = .empty;
    defer marks.deinit(allocator);
    for ([_][]const u8{ "one", "two", "three", "four", "five" }) |name| try marks.put(allocator, name, {});
    var engine = try wiz.rules.RuleEngine.init(&.{
        .{ .name = "existing", .request = &.{.{ .match = .{ .mark = "one" }, .actions = &.{.{ .@"continue" = .{ .mark = "two" } }} }} },
        .{ .name = "insert", .request = &.{.{ .match = .{ .mark = "three" }, .actions = &.{.{ .@"continue" = .{ .mark = "six" } }} }} },
        .{ .name = "case", .request = &.{.{ .match = .{ .mark = "SIX" }, .actions = &.{.{ .reject = .{ .drop = true } }} }} },
        .{ .name = "hit", .request = &.{.{ .match = .{ .mark = "six" }, .actions = &.{.{ .reject = .{ .drop = true } }} }} },
    }, null, allocator);
    defer engine.deinit();
    const result = try engine.evaluateRequest(&.{ .marks = &marks });
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(?usize, 3), result.matched_rule_index);
    try std.testing.expect(marks.contains("six"));
    try std.testing.expectEqual(6, marks.count());
    for (marks.keys(), [_][]const u8{ "one", "two", "three", "four", "five", "six" }) |actual, expected| {
        try std.testing.expectEqualStrings(expected, actual);
    }
}

test "rules: a full mark table accepts an existing mark when growth fails" {
    const wiz = @import("wizdns");
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    const alloc = failing.allocator();
    var marks: ti.rules.request_match.MarkList = .empty;
    defer marks.deinit(alloc);
    try marks.put(alloc, "same", {});
    const size = marks.capacity();
    const names = try a.alloc(u8, size);
    defer a.free(names);
    for (1..size) |i| {
        names[i] = @intCast(i);
        try marks.put(alloc, names[i..][0..1], {});
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var engine = try wiz.rules.RuleEngine.init(&.{
        .{ .name = "duplicate", .request = &.{.{ .match = .{ .mark = "same" }, .actions = &.{.{ .@"continue" = .{ .mark = "same" } }} }} },
        .{ .name = "stop", .request = &.{.{ .match = .{ .mark = "same" }, .actions = &.{.{ .reject = .{ .drop = true } }} }} },
    }, null, a);
    defer engine.deinit();
    const result = try engine.evaluateRequest(&.{ .marks = &marks, .result_allocator = alloc });
    defer result.deinit(alloc);
    try std.testing.expectEqual(@as(?usize, 1), result.matched_rule_index);
    try std.testing.expectEqual(size, marks.count());
}

test "rules: resume verifies both boundaries of dense and sparse candidate lists" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const step = types.RequestRule{ .match = .{ .qname = .{ .full = &.{"hit.test"} } }, .actions = &.{.{ .reject = .{ .drop = true } }} };
    const miss = types.RequestRule{ .match = .{ .qname = .{ .full = &.{"other.test"} } }, .actions = step.actions };
    const rules = [_]types.Rule{
        .{ .name = "one", .request = &.{step} },
        .{ .name = "gap", .request = &.{miss} },
        .{ .name = "two", .request = &.{ step, step, step } },
        .{ .name = "last", .request = &.{step} },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, std.testing.allocator);
    defer engine.deinit();
    for ([_]usize{ 0, 2, 2, 3 }, 0..) |expected, start| {
        const result = try engine.evaluateRequestFromIndex(&.{ .query_domain_lower = "hit.test" }, start);
        defer result.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(?usize, expected), result.matched_rule_index);
    }
}

test "rules: ordered candidate ranges resume merging when a mark enables an earlier rule" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const a = std.testing.allocator;
    const full = types.RequestMatch{ .qname = .{ .full = &.{"a.test"} } };
    const suffix = types.RequestMatch{ .qname = .{ .suffix = &.{"test"} } };
    const stop = &[_]types.Action{.{ .reject = .{ .drop = true } }};
    const rules = [_]types.Rule{
        .{ .name = "first", .request = &.{.{ .match = full, .actions = &.{.{ .@"continue" = .{ .mark = "ready" } }} }} },
        .{ .name = "enabled", .request = &.{.{ .match = .{ .mark = "ready" }, .actions = stop }} },
        .{ .name = "second", .request = &.{.{ .match = full, .actions = stop }} },
        .{ .name = "last", .request = &.{.{ .match = suffix, .actions = stop }} },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, a);
    defer engine.deinit();
    var marks: ti.rules.request_match.MarkList = .empty;
    defer marks.deinit(a);
    const ctx = ti.rules.request_match.RequestMatchContext{ .query_domain_lower = "a.test", .marks = &marks };
    var candidates = engine.request_index.candidates(&ctx, 0);
    for ([_]u32{ 0, 2, 3 }) |rule| try std.testing.expectEqual(rule, candidates.next().?.rule_index);
    try std.testing.expect(candidates.next() == null);
    const result = try engine.evaluateRequest(&ctx);
    defer result.deinit(a);
    try std.testing.expectEqual(@as(?usize, 1), result.matched_rule_index);
}

test "rules: skipping exhausted candidates preserves ordered ranges before and after merging" {
    const wiz = @import("wizdns");
    const stop = &[_]wiz.config.types.Action{.{ .reject = .{ .drop = true } }};
    const rules = [_]wiz.config.types.Rule{
        .{ .name = "full", .request = &.{.{ .match = .{ .qname = .{ .full = &.{"a.test"} } }, .actions = stop }} },
        .{ .name = "suffix", .request = &.{.{ .match = .{ .qname = .{ .suffix = &.{"test"} } }, .actions = stop }} },
        .{ .name = "type", .request = &.{.{ .match = .{ .qtype = &.{"A"} }, .actions = stop }} },
        .{ .name = "listener", .request = &.{.{ .match = .{ .listener = &.{"udp"} }, .actions = stop }} },
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, std.testing.allocator);
    defer engine.deinit();
    const context = ti.rules.request_match.RequestMatchContext{ .query_domain_lower = "a.test", .query_type = 1, .listener_name = "udp" };
    for (0..2) |start| {
        var list = engine.request_index.candidates(&context, start);
        if (start == 0) {
            try std.testing.expectEqual(0, list.next().?.rule_index);
            list.skipRule(1);
        } else {
            try std.testing.expectEqual(1, list.next().?.rule_index);
        }
        try std.testing.expect(list.order == .disjoint);
        try std.testing.expectEqual(2, list.next().?.rule_index);
        try std.testing.expectEqual(3, list.next().?.rule_index);
        try std.testing.expect(list.next() == null);
    }
}

test "rules: escaped label boundaries agree in indexed, hashed and linear predicates" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const a = std.testing.allocator;
    const many: [32][]const u8 = @splat(".b.test");
    for ([_]types.DomainMatcher{
        .{ .suffix = &.{"b.test"} }, .{ .suffix = &.{".b.test"} }, .{ .suffix = &many, .keyword = &.{"never"} }, .{ .suffix = &.{"b.test"}, .keyword = &.{"never"} },
    }) |matcher| {
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "boundary", .request = &.{.{ .match = .{ .qname = matcher }, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
        defer engine.deinit();
        for ([_][]const u8{ "a\\.b.test", "a\\\\.b.test", "a\\..b.test", "a.b.test" }, [_]bool{ false, true, true, true }) |text, expected| {
            const result = try engine.evaluateRequest(&.{ .query_domain_lower = text });
            defer result.deinit(a);
            try std.testing.expectEqual(expected, result.matched_rule_index != null);
        }
    }
    var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "prefix", .request = &.{.{ .match = .{ .qname = .{ .prefix = &.{"a\\."} } }, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
    defer engine.deinit();
    for ([_][]const u8{ "a\\.", "a\\..x", "a\\.x", "a.x" }, [_]bool{ true, true, false, false }) |text, expected| {
        const result = try engine.evaluateRequest(&.{ .query_domain_lower = text });
        defer result.deinit(a);
        try std.testing.expectEqual(expected, result.matched_rule_index != null);
    }
}

test "rules: long escaped names prove full and suffix hits without a linear scan" {
    const wiz = @import("wizdns");
    const a = std.testing.allocator;
    var buf: [wiz.wire.dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const n = try wiz.wire.dns.name.writeLabel(&buf, &@as([63]u8, @splat(255)));
    const label = buf[0..n];
    const suffix = try std.mem.concat(a, u8, &.{ label, ".", label, ".", label, ".", label[0 .. 59 * 4] });
    defer a.free(suffix);
    const dotted = try std.mem.concat(a, u8, &.{ ".", suffix });
    defer a.free(dotted);
    const full = try std.mem.concat(a, u8, &.{ "x", dotted });
    defer a.free(full);
    try std.testing.expectEqual(255, try wiz.wire.dns.name.encodedWireLength(full));
    for ([_]wiz.config.types.DomainMatcher{ .{ .full = &.{full} }, .{ .suffix = &.{suffix} }, .{ .suffix = &.{dotted} } }) |matcher| {
        var engine = try wiz.rules.RuleEngine.init(&.{.{ .name = "long", .request = &.{.{ .match = .{ .qname = matcher }, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
        defer engine.deinit();
        var hit = engine.request_index.candidates(&.{ .query_domain_lower = full }, 0);
        try std.testing.expectEqual(engine.predicates.request_steps.items[0].root_node, hit.next().?.proven_node);
        var miss = engine.request_index.candidates(&.{ .query_domain_lower = full[0 .. full.len - 4] }, 0);
        try std.testing.expect(miss.next() == null);
        var collision = engine.request_index.candidates(&.{ .query_domain_lower = full[0 .. full.len - 768] }, 0);
        try std.testing.expect(collision.next() == null);
    }
}
