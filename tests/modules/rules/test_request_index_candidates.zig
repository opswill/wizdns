// Request candidate merge ordering, duplicates and continuation boundaries.
const std = @import("std");
const ti = @import("wizdns").internals;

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
    var all = engine.request_index.candidates(&context, 0);
    for (0..4) |order| {
        const candidate = all.next() orelse return error.MissingCandidate;
        try std.testing.expectEqual(order, candidate.order);
    }
    try std.testing.expect(all.next() == null);

    var continued = engine.request_index.candidates(&context, 1);
    try std.testing.expectEqual(@as(usize, 1), continued.next().?.order);
    continued.skipRule(1);
    try std.testing.expectEqual(@as(usize, 3), continued.next().?.order);
    try std.testing.expect(continued.next() == null);

    var sparse = engine.request_index.candidates(&.{}, 0);
    try std.testing.expectEqual(@as(usize, 0), sparse.next().?.order);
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
