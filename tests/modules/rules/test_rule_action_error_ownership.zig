// Verifies modified rule packets are released once on action errors.

const std = @import("std");
const wizdns = @import("wizdns");
const types = wizdns.config.types;
const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

test "rules.engine: action errors release modified packets once" {
    const allocator = std.testing.allocator;
    const packet = try buildDnsQuery(allocator, 1, "errors.example", 1);
    defer allocator.free(packet);
    for ([_]struct { response: bool, terminal: ?types.Action, err: anyerror }{
        .{ .response = false, .terminal = .{ .accept = {} }, .err = error.InvalidActionForPhase },
        .{ .response = false, .terminal = null, .err = error.NoTerminatingAction },
        .{ .response = true, .terminal = .{ .reject = .{} }, .err = error.InvalidRejectAction },
    }) |case| {
        var actions = [_]types.Action{
            .{ .modify = .{ .set = .{ .edns = .{ .ecs = "192.0.2.0/24" } } } },
            case.terminal orelse .{ .accept = {} },
        };
        const selected = actions[0..if (case.terminal == null) @as(usize, 1) else 2];
        const request_steps = [_]types.RequestRule{.{ .match = .{ .@"and" = &.{} }, .actions = selected }};
        const response_steps = [_]types.ResponseRule{.{ .match = .{ .@"and" = &.{} }, .actions = selected }};
        const rules = [_]types.Rule{.{
            .name = "invalid-actions",
            .request = if (case.response) null else &request_steps,
            .response = if (case.response) &response_steps else null,
        }};
        var engine = try wizdns.rules.RuleEngine.init(&rules, null, allocator);
        defer engine.deinit();
        packet[2] = if (case.response) 0x81 else 0x01;
        if (case.response) {
            try std.testing.expectError(case.err, engine.evaluateResponse(packet, try wizdns.wire.dns.parseHeader(packet), null, null, 0, allocator));
        } else {
            const context = wizdns.internals.rules.request_match.RequestMatchContext{
                .request_packet = packet,
                .query_domain = "errors.example",
                .query_type = 1,
                .result_allocator = allocator,
            };
            try std.testing.expectError(case.err, engine.evaluateRequest(&context));
        }
    }
}
