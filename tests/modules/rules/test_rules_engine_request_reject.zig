// Rules rules engine request reject tests.

const std = @import("std");
const RuleEngine = @import("wizdns").rules.RuleEngine;
const rules = @import("wizdns").internals.rules;
const types = @import("wizdns").config.types;

test "rules.engine: request match -> reject NXDOMAIN" {
    const allocator = std.testing.allocator;

    // 构造一个永远为真的 match：and([]) => true
    const match = types.RequestMatch{ .@"and" = &.{} };

    const actions = &[_]types.Action{
        .{ .reject = .{ .rcode = "NXDOMAIN" } },
    };

    const req_rule = types.RequestRule{ .match = match, .actions = actions };
    const rule = types.Rule{ .name = "r1", .request = &[_]types.RequestRule{req_rule} };

    var engine = try RuleEngine.init(
        &[_]types.Rule{rule},
        null,
        allocator,
    );
    defer engine.deinit();

    const ctx = rules.request_match.RequestMatchContext{ .request_id = "t1" };
    const res = try engine.evaluateRequest(&ctx);

    try std.testing.expectEqual(@as(?usize, 0), res.matched_rule_index);

    switch (res.action) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedActionResult,
    }
}
