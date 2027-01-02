// Request and response rule matrix tests.

const std = @import("std");
const ti = @import("wizdns").internals;
const fixtures = @import("../support/upstream_fixtures.zig");

const config_types = @import("wizdns").config.types;
const resources_mod = @import("wizdns").resources;
const RuleEngine = @import("wizdns").rules.RuleEngine;
const rules_mod = ti.rules;
const dns = @import("wizdns").wire.dns;
const edns_mod = @import("wizdns").wire.dns.edns;
const dns_resolve = @import("wizdns").platform.compat.dns_resolve;

fn buildDnssecOkEdns(allocator: std.mem.Allocator) !edns_mod.EdnsOpt {
    var builder = edns_mod.EdnsOptBuilder.init(allocator);
    errdefer builder.deinit();
    builder.dnssec_ok = true;
    return try builder.build();
}

fn extractSingleAnswerIp(packet: []const u8, allocator: std.mem.Allocator) ![]u8 {
    var pos: usize = 12;
    const qname = try dns.reconstructName(packet, &pos, allocator);
    defer allocator.free(qname);
    pos += 4;
    const rr = try dns.parseResourceRecord(packet, &pos, allocator);
    defer allocator.free(rr.name);
    return (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse error.TestUnexpectedResult;
}

test "rules: request rule matrix keeps complex matches and action chains stable" {
    const allocator = std.testing.allocator;

    var domain_resource_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer domain_resource_mgr.deinit();
    try domain_resource_mgr.addResource(.{ .name = "blocked_domains", .type = .@"inline", .format = .domain_list, .source = .{ .@"inline" = .{ .data = &[_][]const u8{"blocked.slow.test"} } } });
    try domain_resource_mgr.addResource(.{ .name = "loopback_addrs", .type = .@"inline", .format = .addr_list, .source = .{ .@"inline" = .{ .data = &[_][]const u8{"127.0.0.0/8"} } } });
    try domain_resource_mgr.addResource(.{ .name = "hosts_reply", .type = .@"inline", .format = .hosts, .source = .{ .@"inline" = .{ .data = &[_][]const u8{"9.9.9.9 reply.slow.test"} } } });

    const never_qname = config_types.RequestMatch{ .qname = .{ .full = &[_][]const u8{"never.slow.test"} } };
    const mark_exists_match = config_types.RequestMatch{ .exists = .{ .mark = true } };
    const all_day = [_]config_types.TimeRange{.{ .start_minutes = 0, .end_minutes = 1439 }};
    const complex_steps = [_]config_types.RequestMatch{
        .{ .qname = .{ .full = &[_][]const u8{"complex.slow.test"} } },
        .{ .qtype = &[_][]const u8{"A"} },
        .{ .source_addr = .{ .resource = &[_][]const u8{"loopback_addrs"} } },
        .{ .exists = .{ .edns = .{ .present = true } } },
        .{ .edns = .{ .dnssec_ok = true } },
        .{ .time_range = all_day[0..] },
        .{ .not = &never_qname },
    };
    const complex_actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }};
    const blocked_actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "NXDOMAIN" } }};
    const continue_actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "v6" } }};
    const mark_actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u2" } }};
    const reply_actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "NOERROR", .resource = "hosts_reply" } }};
    const drop_actions = &[_]config_types.Action{.{ .reject = .{ .drop = true } }};

    const rules = [_]config_types.Rule{
        .{ .name = "complex", .request = &[_]config_types.RequestRule{.{ .match = .{ .@"and" = complex_steps[0..] }, .actions = complex_actions }} },
        .{ .name = "blocked", .request = &[_]config_types.RequestRule{.{ .match = .{ .qname = .{ .resource = &[_][]const u8{"blocked_domains"} } }, .actions = blocked_actions }} },
        .{ .name = "mark-set", .request = &[_]config_types.RequestRule{.{ .match = .{ .qtype = &[_][]const u8{"AAAA"} }, .actions = continue_actions }} },
        .{ .name = "mark-use", .request = &[_]config_types.RequestRule{.{ .match = .{ .@"and" = &[_]config_types.RequestMatch{ .{ .mark = "v6" }, mark_exists_match } }, .actions = mark_actions }} },
        .{ .name = "reply", .request = &[_]config_types.RequestRule{.{ .match = .{ .qname = .{ .full = &[_][]const u8{"reply.slow.test"} } }, .actions = reply_actions }} },
        .{ .name = "drop", .request = &[_]config_types.RequestRule{.{ .match = .{ .qname = .{ .full = &[_][]const u8{"drop.slow.test"} } }, .actions = drop_actions }} },
    };

    var engine = try RuleEngine.init(rules[0..], &domain_resource_mgr, allocator);
    defer engine.deinit();

    for (0..16) |_| {
        var edns_opt = try buildDnssecOkEdns(allocator);
        defer edns_opt.deinitOwned(allocator);
        const complex_query = try fixtures.buildDnsQuery(allocator, 0x8001, "complex.slow.test", 1);
        defer allocator.free(complex_query);

        var marks: rules_mod.request_match.MarkList = .empty;
        defer marks.deinit(allocator);
        var complex_result = try engine.evaluateRequest(&.{
            .request_id = "rq-complex",
            .result_allocator = allocator,
            .marks = &marks,
            .resource_manager = &domain_resource_mgr,
            .source_addr = try dns_resolve.parseIpLiteral("127.0.0.1", 5300),
            .query_domain = "complex.slow.test",
            .query_domain_lower = "complex.slow.test",
            .query_type = 1,
            .request_packet = complex_query,
            .request_edns = edns_opt,
        });
        defer complex_result.deinit(allocator);
        switch (complex_result.action) {
            .forward => |target| switch (target) {
                .named => |name| try std.testing.expectEqualStrings("u1", name),
                else => return error.UnexpectedActionResult,
            },
            else => return error.UnexpectedActionResult,
        }

        const blocked_query = try fixtures.buildDnsQuery(allocator, 0x8002, "blocked.slow.test", 1);
        defer allocator.free(blocked_query);
        var blocked_result = try engine.evaluateRequest(&.{
            .request_id = "rq-blocked",
            .result_allocator = allocator,
            .resource_manager = &domain_resource_mgr,
            .query_domain = "blocked.slow.test",
            .query_domain_lower = "blocked.slow.test",
            .query_type = 1,
            .request_packet = blocked_query,
        });
        defer blocked_result.deinit(allocator);
        switch (blocked_result.action) {
            .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
            else => return error.UnexpectedActionResult,
        }

        const v6_query = try fixtures.buildDnsQuery(allocator, 0x8003, "mark.slow.test", 28);
        defer allocator.free(v6_query);
        var v6_marks: rules_mod.request_match.MarkList = .empty;
        defer v6_marks.deinit(allocator);
        var v6_result = try engine.evaluateRequest(&.{
            .request_id = "rq-v6",
            .result_allocator = allocator,
            .marks = &v6_marks,
            .query_domain = "mark.slow.test",
            .query_domain_lower = "mark.slow.test",
            .query_type = 28,
            .request_packet = v6_query,
        });
        defer v6_result.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), v6_marks.keys().len);
        try std.testing.expectEqualStrings("v6", v6_marks.keys()[0]);
        switch (v6_result.action) {
            .forward => |target| switch (target) {
                .named => |name| try std.testing.expectEqualStrings("u2", name),
                else => return error.UnexpectedActionResult,
            },
            else => return error.UnexpectedActionResult,
        }

        const reply_query = try fixtures.buildDnsQuery(allocator, 0x8004, "reply.slow.test", 1);
        defer allocator.free(reply_query);
        var reply_result = try engine.evaluateRequest(&.{
            .request_id = "rq-reply",
            .result_allocator = allocator,
            .resource_manager = &domain_resource_mgr,
            .query_domain = "reply.slow.test",
            .query_domain_lower = "reply.slow.test",
            .query_type = 1,
            .request_packet = reply_query,
        });
        defer reply_result.deinit(allocator);
        switch (reply_result.action) {
            .reply_response => |packet| {
                try std.testing.expect((try dns.parseHeader(packet)).ancount > 0);
            },
            else => return error.UnexpectedActionResult,
        }

        const drop_query = try fixtures.buildDnsQuery(allocator, 0x8005, "drop.slow.test", 1);
        defer allocator.free(drop_query);
        var drop_result = try engine.evaluateRequest(&.{
            .request_id = "rq-drop",
            .result_allocator = allocator,
            .query_domain = "drop.slow.test",
            .query_domain_lower = "drop.slow.test",
            .query_type = 1,
            .request_packet = drop_query,
        });
        defer drop_result.deinit(allocator);
        switch (drop_result.action) {
            .reject_drop => {},
            else => return error.UnexpectedActionResult,
        }
    }
}

test "rules: response rule matrix preserves modify accept continue and drop semantics" {
    const allocator = std.testing.allocator;

    const modify_actions = &[_]config_types.Action{
        .{ .modify = .{ .set = .{ .rdata = .{ .addr = &[_][]const u8{"5.6.7.8"}, .ttl = 120 } } } },
        .{ .accept = {} },
    };
    const reject_actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "SERVFAIL" } }};
    const continue_actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "fallback" } }};
    const drop_actions = &[_]config_types.Action{.{ .reject = .{ .drop = true } }};

    const modify_rule = config_types.Rule{
        .name = "modify-rule",
        .request = &[_]config_types.RequestRule{.{ .match = .{ .qname = .{ .full = &[_][]const u8{"resp.slow.test"} } }, .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "default" } }} }},
        .response = &[_]config_types.ResponseRule{
            .{ .match = .{ .answer = .{ .type = &[_][]const u8{"A"} } }, .actions = modify_actions },
            .{ .match = .{ .answer = .{ .type = &[_][]const u8{"A"} } }, .actions = reject_actions },
        },
    };
    const continue_rule = config_types.Rule{
        .name = "continue-rule",
        .request = &[_]config_types.RequestRule{.{ .match = .{ .qname = .{ .full = &[_][]const u8{"resp.slow.test"} } }, .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "default" } }} }},
        .response = &[_]config_types.ResponseRule{.{ .match = .{ .answer = .{ .type = &[_][]const u8{"A"} } }, .actions = continue_actions }},
    };
    const drop_rule = config_types.Rule{
        .name = "drop-rule",
        .request = &[_]config_types.RequestRule{.{ .match = .{ .qname = .{ .full = &[_][]const u8{"resp.slow.test"} } }, .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "default" } }} }},
        .response = &[_]config_types.ResponseRule{.{ .match = .{ .answer = .{ .type = &[_][]const u8{"A"} } }, .actions = drop_actions }},
    };
    const rules = [_]config_types.Rule{ modify_rule, continue_rule, drop_rule };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const query = try fixtures.buildDnsQuery(allocator, 0x8100, "resp.slow.test", 1);
    defer allocator.free(query);
    const response = try dns.buildHostsResponse(query, &[_][]const u8{"1.2.3.4"}, 1, allocator);
    defer allocator.free(response);
    const header = try dns.parseHeader(response);

    for (0..16) |_| {
        var modify_result = try engine.evaluateResponse(response, header, query, "resp", 0, allocator);
        defer modify_result.deinit(allocator);
        try std.testing.expect(modify_result.modified_packet != null);
        const modified_packet = modify_result.modified_packet orelse return error.TestUnexpectedResult;
        const ip = try extractSingleAnswerIp(modified_packet, allocator);
        defer allocator.free(ip);
        try std.testing.expectEqualStrings("5.6.7.8", ip);

        var continue_result = try engine.evaluateResponse(response, header, query, "resp", 1, allocator);
        defer continue_result.deinit(allocator);
        try std.testing.expect(continue_result.action == null);
        try std.testing.expect(continue_result.modified_packet == null);
        try std.testing.expectEqual(@as(?usize, 2), continue_result.continue_from_index);
        try std.testing.expectEqualStrings("fallback", continue_result.continue_mark.?);

        var drop_result = try engine.evaluateResponse(response, header, query, "resp", 2, allocator);
        defer drop_result.deinit(allocator);
        switch (drop_result.action.?) {
            .reject_drop => {},
            else => return error.UnexpectedActionResult,
        }
    }
}
