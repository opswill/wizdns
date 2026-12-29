// Request candidate merge ordering, duplicates and continuation boundaries.
const std = @import("std");
const ti = @import("wizdns").internals;
const ref_eval = @import("../../support/rules/reference_eval.zig");

test "rules: candidate merge preserves order and resets active slots between queries" {
    const types = @import("wizdns").config.types;
    const actions = &[_]types.Action{.{ .@"continue" = .{} }};
    const rules = [_]types.Rule{
        .{ .name = "fallback", .request = &.{.{ .match = .{ .mark = "m" }, .actions = actions }} },
        .{ .name = "suffix", .request = &.{
            .{ .match = .{ .qname = .{ .suffix = &.{ "test", ".test", "a.test" } } }, .actions = actions },
            .{ .match = .{ .qtype = &.{"A"} }, .actions = actions },
        } },
        .{ .name = "listener", .request = &.{.{ .match = .{ .listener = &.{"udp"} }, .actions = actions }} },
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
    var all = engine.request_index.candidates(&ctx_with_mark, 0);
    for (0..4) |order| {
        const candidate = all.next() orelse return error.MissingCandidate;
        try std.testing.expectEqual(@as(u32, @intCast(order)), candidate.order);
    }
    try std.testing.expect(all.next() == null);

    var continued = engine.request_index.candidates(&context, 1);
    try std.testing.expectEqual(@as(u32, 1), continued.next().?.order);
    continued.skipRule(1);
    try std.testing.expectEqual(@as(u32, 3), continued.next().?.order);
    try std.testing.expect(continued.next() == null);

    var sparse = engine.request_index.candidates(&.{}, 0);
    try std.testing.expect(sparse.next() == null);
    var empty = engine.request_index.candidates(&context, rules.len);
    try std.testing.expect(empty.next() == null);
}

fn checkMixedIndex(allocator: std.mem.Allocator) !void {
    const types = @import("wizdns").config.types;
    const reject = &[_]types.Action{.{ .reject = .{ .drop = true } }};
    const rules = [_]types.Rule{
        .{ .name = "mixed", .request = &.{.{
            .match = .{ .qname = .{ .full = &.{"other.test"}, .suffix = &.{"Example.Test."} } },
            .actions = reject,
        }} },
        .{ .name = "exact", .request = &.{.{
            .match = .{ .qname = .{ .full = &.{ "A.Example.Test.", "a.example.test" } } },
            .actions = reject,
        }} },
    };
    var engine = try @import("wizdns").rules.RuleEngine.init(&rules, null, allocator);
    defer engine.deinit();
    const context = ti.rules.request_match.RequestMatchContext{ .query_domain_lower = "a.example.test." };
    const first = try engine.evaluateRequest(&context);
    try std.testing.expectEqual(@as(?usize, 0), first.matched_rule_index);
    const next = try engine.evaluateRequestFromIndex(&context, 1);
    try std.testing.expectEqual(@as(?usize, 1), next.matched_rule_index);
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
    const rules = [_]types.Rule{
        .{ .name = "and", .request = &.{.{ .match = .{ .@"and" = &.{ qtype, exact } }, .actions = reject }} },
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
    const step1 = engine.predicates.rules[1].request_steps.start;
    try std.testing.expectEqual(engine.predicates.request_steps.items[step1].root_node, indexed.next().?.proven_node);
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
    try std.testing.expect(engine.predicates.request_options and engine.predicates.needsResponseOptions(1));
    try std.testing.expect(!engine.predicates.needsResponseOptions(0));
    const ip_step = engine.predicates.rules[0].request_steps.start;
    const ip_node = engine.predicates.request_steps.items[ip_step].root_node;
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

test "rules: continuation jumps past duplicate keys and removes exhausted lists" {
    const wiz = @import("wizdns");
    const types = wiz.config.types;
    const actions = &[_]types.Action{.{ .@"continue" = .{} }};
    const step = types.RequestRule{ .match = .{ .qtype = &.{ "A", "TYPE1", "A" } }, .actions = actions };
    var rules: [128]types.Rule = undefined;
    for (&rules) |*rule| rule.* = .{ .name = "same", .request = &.{ step, step } };
    rules[100].request = &.{
        .{ .match = .{ .qname = .{ .full = &.{ "a.test", "A.TEST.", "a.test" }, .suffix = &.{ "test", ".test" } } }, .actions = actions },
        step,
    };
    var engine = try wiz.rules.RuleEngine.init(&rules, null, std.testing.allocator);
    defer engine.deinit();
    try std.testing.expectEqual(1, engine.request_index.qname_full.get("a.test").?.items.len);
    try std.testing.expectEqual(255, engine.request_index.qtype.get(1).?.items.len);
    var list = engine.request_index.candidates(&.{ .query_domain_lower = "a.test", .query_type = 1 }, 100);
    try std.testing.expectEqual(4, list.count);
    try std.testing.expectEqual(200, list.next().?.order);
    try std.testing.expectEqual(1, list.count);
    list.skipRule(100);
    try std.testing.expectEqual(202, list.next().?.order);
    list.skipRule(126);
    try std.testing.expectEqual(254, list.next().?.order);
    try std.testing.expectEqual(255, list.next().?.order);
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
