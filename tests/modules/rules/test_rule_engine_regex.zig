// RuleEngine regular-expression compilation and matching tests.

const std = @import("std");
const rules = @import("wizdns").rules;
const types = @import("wizdns").config.types;

test "rules.engine: invalid request and response regex fail during initialization" {
    const request_rules = [_]types.RequestRule{.{
        .match = .{ .qname = .{ .regex = &.{"("} } },
        .actions = &.{},
    }};
    const response_rules = [_]types.ResponseRule{.{
        .match = .{ .answer = .{ .rdata = .{ .text = .{ .regex = &.{"("} } } } },
        .actions = &.{},
    }};

    try std.testing.expectError(
        error.InvalidRegex,
        rules.RuleEngine.init(&.{.{ .name = "request", .request = &request_rules }}, null, std.testing.allocator),
    );
    try std.testing.expectError(
        error.InvalidRegex,
        rules.RuleEngine.init(&.{.{ .name = "response", .response = &response_rules }}, null, std.testing.allocator),
    );
}

test "rules.engine: all configured regex patterns remain compiled" {
    const patterns = [_][]const u8{
        "^one$",
        "^two$",
        "^three$",
        "^four$",
        "^five$",
        "^six$",
        "^seven$",
        "^eight$",
        "^target\\.test$",
    };
    const actions = [_]types.Action{.{ .reject = .{ .rcode = "NXDOMAIN" } }};
    const request_rules = [_]types.RequestRule{.{
        .match = .{ .qname = .{ .regex = &patterns } },
        .actions = &actions,
    }};
    const configured_rules = [_]types.Rule{.{ .name = "regex", .request = &request_rules }};

    var engine = try rules.RuleEngine.init(&configured_rules, null, std.testing.allocator);
    defer engine.deinit();

    const result = try engine.evaluateRequest(&.{ .query_domain_lower = "target.test" });
    switch (result.action) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedActionResult,
    }
}

test "rules.engine: regex batches keep DNS and TXT case semantics and stop on match or error" {
    const allocator = std.testing.allocator;
    const dns = @import("wizdns").wire.dns;
    const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;
    const patterns = [_][]const u8{ "^(other)$", "^HELLO$", "(*LIMIT_MATCH=1)(*NO_START_OPT)(a+)+$", ".*" };
    const reject = [_]types.Action{.{ .reject = .{ .drop = true } }};
    var engine = try rules.RuleEngine.init(&.{.{
        .name = "case",
        .request = &.{.{ .match = .{ .qname = .{ .regex = patterns[0..2] } }, .actions = &reject }},
        .response = &.{.{ .match = .{ .answer = .{ .rdata = .{ .text = .{ .regex = &patterns } } } }, .actions = &reject }},
    }}, null, allocator);
    defer engine.deinit();

    const request = try engine.evaluateRequest(&.{ .query_domain_lower = "hello" });
    defer request.deinit(allocator);
    try std.testing.expect(request.action == .reject_drop);

    const query = try buildDnsQuery(allocator, 1, "hello", 16);
    defer allocator.free(query);
    const reply = try dns.buildReplyResponse(query, 0, .{}, &.{.{
        .name = "hello",
        .rtype = .TXT,
        .ttl = 60,
        .rdata = .{ .TXT = "HELLO" },
    }}, &.{}, &.{}, allocator);
    defer allocator.free(reply);
    const response = try engine.evaluateResponse(reply, try dns.parseHeader(reply), null, null, 0, allocator);
    defer response.deinit(allocator);
    try std.testing.expect(response.action.? == .reject_drop);

    const text = &engine.regex_store.text;
    try std.testing.expect(!try text.matchAny(patterns[0..2], "hello"));
    try std.testing.expectError(error.RegexMatchFailed, text.matchAny(&patterns, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!"));
    try std.testing.expect(try text.matchAny(&patterns, "HELLO"));
}
