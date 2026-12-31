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
        .response = &.{
            .{ .match = .{ .answer = .{ .rdata = .{ .text = .{ .regex = patterns[0..2] } } } }, .actions = &reject },
            .{ .match = .{ .answer = .{ .rdata = .{ .text = .{ .regex = &patterns } } } }, .actions = &reject },
        },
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

    var scratch: @import("wizdns").internals.rules.request_match.Scratch = .{};
    defer scratch.deinit();
    const PatternSet = @TypeOf(engine.predicates.text);
    const short_codes = engine.predicates.text.owned_batches.items[0];
    const full_codes = engine.predicates.text.owned_batches.items[1];
    try std.testing.expect(!try PatternSet.matchCodes(short_codes, "hello", &scratch));
    try std.testing.expectError(error.RegexMatchFailed, PatternSet.matchCodes(full_codes, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!", &scratch));
    try std.testing.expect(try PatternSet.matchCodes(full_codes, "HELLO", &scratch));
}

test "rules.engine: anchored domain misses defer scratch without skipping regex alternatives" {
    const patterns = [_][]const u8{ "^FIRST[.]test$", "^second\\.test$", "^other$", "^ab?c$", "^no|yes$", "^a[.]test|other$", "^x.*$" };
    var engine = try rules.RuleEngine.init(&.{.{
        .name = "prefix",
        .request = &.{.{ .match = .{ .qname = .{ .regex = &patterns } }, .actions = &.{} }},
    }}, null, std.testing.allocator);
    defer engine.deinit();
    var scratch: @import("wizdns").internals.rules.request_match.Scratch = .{};
    defer scratch.deinit();
    const PatternSet = @TypeOf(engine.predicates.domain);
    const codes = engine.predicates.domain.owned_batches.items[0];
    try std.testing.expect(!try PatternSet.matchCodes(codes[0..3], "missing", &scratch));
    try std.testing.expect(scratch.state == null);
    for ([_][]const u8{ "first.test", "SECOND.TEST", "other\n", "ac", "yes", "other", "xyz" }, 0..) |subject, i| {
        try std.testing.expect(try PatternSet.matchCodes(codes[i..][0..1], subject, &scratch));
    }
    try std.testing.expect(!try PatternSet.matchCodes(codes[0..1], "firstXtest", &scratch));
}
