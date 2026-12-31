// Resources resources plus rules tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const config_types = @import("wizdns").config.types;
const resources_mod = @import("wizdns").resources;
const RuleEngine = @import("wizdns").rules.RuleEngine;
const rules_mod = ti.rules;
const dns = @import("wizdns").wire.dns;
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_asserts = @import("../../support/asserts/dns_packet_asserts.zig");

const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

test "integration: resources + rules (request reply(resource=hosts)) returns reply_response" {
    const allocator = std.testing.allocator;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "hosts1",
        .type = .@"inline",
        .format = .hosts,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{
            "1.2.3.4 a.test",
        } } },
    });

    const match = config_types.RequestMatch{ .qname = .{ .full = &[_][]const u8{"a.test"} } };
    const actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0", .resource = "hosts1" } }};

    const req_rule = config_types.RequestRule{ .match = match, .actions = actions };
    const rule = config_types.Rule{ .name = "r1", .request = &[_]config_types.RequestRule{req_rule} };

    var engine = try RuleEngine.init(
        &[_]config_types.Rule{rule},
        &res_mgr,
        allocator,
    );
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0xBEEF, "a.test", 1);
    defer allocator.free(q);

    const ctx = rules_mod.request_match.RequestMatchContext{
        .request_id = "i1",
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
    };

    const res = try engine.evaluateRequest(&ctx);
    defer res.deinit(allocator);

    try std.testing.expectEqual(@as(?usize, 0), res.matched_rule_index);

    switch (res.action) {
        .reply_response => |pkt| {
            const hdr = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u16, 0xBEEF), hdr.id);
            try std.testing.expectEqual(@as(u16, 1), hdr.qdcount);
            try std.testing.expect(hdr.ancount > 0);
            try std.testing.expectEqual(@as(u8, 0), hdr.rcode);
            const ip = try dns_asserts.extractSingleAnswerIp(pkt, allocator);
            defer allocator.free(ip);
            try std.testing.expectEqualStrings("1.2.3.4", ip);
        },
        else => return error.UnexpectedActionResult,
    }
}

test "integration: resources + rules (qname.resource) uses context resource_manager" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "domains.txt", "ads.test\n");

    const domains_path = try t.pathAlloc(allocator, "domains.txt");
    defer allocator.free(domains_path);

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "domains1",
        .type = .local,
        .format = .domain_list,
        .source = .{ .local = .{ .path = domains_path } },
    });

    const match = config_types.RequestMatch{ .qname = .{ .resource = &[_][]const u8{"domains1"} } };
    const actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "NXDOMAIN" } }};

    const req_rule = config_types.RequestRule{ .match = match, .actions = actions };
    const rule = config_types.Rule{ .name = "r1", .request = &[_]config_types.RequestRule{req_rule} };

    var engine = try RuleEngine.init(
        &[_]config_types.Rule{rule},
        &res_mgr,
        allocator,
    );
    defer engine.deinit();

    const ctx = rules_mod.request_match.RequestMatchContext{
        .request_id = "i2",
        .resource_manager = &res_mgr,
        .query_domain = "ads.test",
        .query_domain_lower = "ads.test",
    };

    const res = try engine.evaluateRequest(&ctx);
    defer res.deinit(allocator);
    switch (res.action) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedActionResult,
    }
    const literal = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 8, 'a', 'd', 's', '.', 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
    var buf: [dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const parsed = try dns.parseRequestIntoBuffer(&literal, &buf);
    const distinct = try engine.evaluateNormalizedRequestFromIndex(&.{ .resource_manager = &res_mgr, .query_domain_lower = parsed.name }, null);
    defer distinct.deinit(allocator);
    try std.testing.expect(distinct.action == .forward);
    var unmatched_ctx = ctx;
    unmatched_ctx.query_domain = "allowed.test";
    unmatched_ctx.query_domain_lower = "allowed.test";
    const unmatched = try engine.evaluateRequest(&unmatched_ctx);
    defer unmatched.deinit(allocator);
    try std.testing.expect(unmatched.action == .forward);
    try std.testing.expect(unmatched.matched_rule_index == null);
}

fn checkBoundResources(allocator: std.mem.Allocator, manager: *resources_mod.ResourceManager, other: *resources_mod.ResourceManager) !void {
    const names = [_][]const u8{ "missing", "list", "list" };
    const actions = &[_]config_types.Action{.{ .reject = .{ .drop = true } }};
    const match = config_types.RequestMatch{ .qname = .{ .resource = &names } };
    var engine = try RuleEngine.init(&.{.{ .name = "bound", .request = &.{.{ .match = match, .actions = actions }} }}, manager, allocator);
    defer engine.deinit();
    const root_node = engine.predicates.request_steps.items[0].root_node;
    const matcher_idx = engine.predicates.request_nodes.items[root_node].qname;
    const refs = engine.predicates.domain_matchers.items[matcher_idx].bound_resources.?;
    try std.testing.expect(refs[0] == null and refs[1] != null and refs[1] == refs[2]);
    try std.testing.expect(engine.predicates.manager == manager);
    try std.testing.expect(engine.predicates.manager != other);
    for ([_]*resources_mod.ResourceManager{ manager, other, manager }) |source| {
        const result = try engine.evaluateRequest(&.{ .query_domain = "ADS.Test.", .resource_manager = source });
        defer result.deinit(allocator);
        try std.testing.expectEqual(source == manager, result.action == .reject_drop);
    }
}

test "rules: frozen resource bindings preserve manager identity, absent entries and allocation rollback" {
    const allocator = std.testing.allocator;
    var first = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer first.deinit();
    var second = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer second.deinit();
    for ([_]*resources_mod.ResourceManager{ &first, &second }, [_][]const []const u8{ &.{"ads.test"}, &.{"other.test"} }) |manager, data| {
        try manager.addResource(.{ .name = "list", .type = .@"inline", .format = .domain_list, .source = .{ .@"inline" = .{ .data = data } } });
        manager.freeze();
    }
    try std.testing.checkAllAllocationFailures(allocator, checkBoundResources, .{ &first, &second });
}
