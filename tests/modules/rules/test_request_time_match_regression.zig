// Checks mixed system and explicit timezones retain each range's local-time semantics.

const std = @import("std");
const ti = @import("wizdns").internals;
const ref_eval = @import("../../support/rules/reference_eval.zig");

test "rules.request_match: mixed timezones preserve range order independence" {
    const time = @import("wizdns").platform.compat.time;
    const local = try time.getLocalTimeAtEpochSeconds(time.epochSeconds());
    const local_minutes = @as(u16, local.hour) * 60 + local.minute;
    const utc = try (try time.Timezone.init(std.testing.allocator, "UTC")).localAt(time.epochSeconds());
    const utc_minutes = @as(u16, utc.hour) * 60 + utc.minute;
    const distance = (local_minutes + 1440 - utc_minutes) % 1440;
    const other_timezone: []const u8 = if (distance > 300 and distance < 1140) "UTC" else "UTC+12:00";

    var ranges = [_]@import("wizdns").config.types.TimeRange{
        .{
            .start_minutes = (local_minutes + 1438) % 1440,
            .end_minutes = (local_minutes + 2) % 1440,
        },
        .{
            .start_minutes = 0,
            .end_minutes = 1439,
            .timezone = try time.Timezone.init(std.testing.allocator, other_timezone),
            .date_range = .{ .start_date = 19700101, .end_date = 19700101 },
        },
    };
    const match = @import("wizdns").config.types.RequestMatch{ .time_range = &ranges };
    const context = ti.rules.request_match.RequestMatchContext{};
    try std.testing.expect(try ref_eval.evaluateRequestMatch(&match, &context, std.testing.allocator));
    std.mem.swap(@import("wizdns").config.types.TimeRange, &ranges[0], &ranges[1]);
    try std.testing.expect(try ref_eval.evaluateRequestMatch(&match, &context, std.testing.allocator));
}

test "rules: alternating timezone conversions stay local to one condition" {
    const wiz = @import("wizdns");
    const current = try (wiz.platform.compat.time.Timezone{ .fixed = 0 }).localAt(wiz.platform.compat.time.epochSeconds());
    const minutes = @as(u16, current.hour) * 60 + current.minute;
    const miss: wiz.config.types.TimeRange = .{
        .start_minutes = 0,
        .end_minutes = 1439,
        .timezone = .{ .fixed = 0 },
        .date_range = .{ .start_date = 19700101, .end_date = 19700101 },
    };
    var other = miss;
    other.timezone = .{ .fixed = 43200 };
    var last = miss;
    last.date_range = null;
    last.start_minutes = (minutes + 1438) % 1440;
    last.end_minutes = (minutes + 2) % 1440;
    var ranges = [_]wiz.config.types.TimeRange{ miss, other, last };
    const match = wiz.config.types.RequestMatch{ .time_range = &ranges };
    const evaluate = ref_eval.evaluateRequestMatch;
    for ([_]bool{ true, false }) |hit| {
        if (!hit) ranges[2].timezone = other.timezone;
        try std.testing.expectEqual(hit, try evaluate(&match, &.{}, std.testing.allocator));
        try expectCompiled(std.testing.allocator, match, hit, null);
    }
}

test "rules: compiled time ranges agree with the reference for empty, same and mixed zones" {
    const wiz = @import("wizdns");
    const allocator = std.testing.allocator;
    const miss: wiz.config.types.TimeRange = .{
        .start_minutes = 0,
        .end_minutes = 1439,
        .timezone = .{ .fixed = 0 },
        .date_range = .{ .start_date = 19700101, .end_date = 19700101 },
    };
    var hit = miss;
    hit.date_range = null;
    var other = miss;
    other.timezone = .{ .fixed = 3600 };
    var third = miss;
    third.timezone = .{ .fixed = -3600 };
    var no_days = hit;
    no_days.weekdays_mask = 0;
    var every_day = hit;
    every_day.weekdays_mask = 0x7f;
    const cases = [_][]const wiz.config.types.TimeRange{
        &.{},
        &.{ miss, miss },
        &.{ miss, hit },
        &.{ miss, other, hit },
        &.{ miss, other, miss, third, other, hit },
        &.{ miss, miss, other, other, third, other, hit },
        &.{ no_days, no_days },
        &.{ no_days, other, every_day },
        &.{ no_days, other, third, every_day },
    };
    for (cases) |ranges| {
        const match = wiz.config.types.RequestMatch{ .time_range = ranges };
        try expectCompiled(allocator, match, try ref_eval.evaluateRequestMatch(&match, &.{}, allocator), null);
    }
}

fn expectCompiled(allocator: std.mem.Allocator, match: @import("wizdns").config.types.RequestMatch, expected: bool, checks: ?usize) !void {
    const wiz = @import("wizdns");
    var engine = try wiz.rules.RuleEngine.init(&.{.{
        .name = "time",
        .request = &.{.{ .match = match, .actions = &.{.{ .reject = .{ .drop = true } }} }},
    }}, null, allocator);
    defer engine.deinit();
    if (checks) |count| try std.testing.expectEqual(count, engine.predicates.time_transitions.items.len);
    const result = try engine.evaluateRequest(&.{});
    defer result.deinit(allocator);
    try std.testing.expectEqual(expected, result.action == .reject_drop);
}

test "rules: duplicate time ranges share checks and compilation rolls back on allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkDuplicateRanges, .{});
}

fn checkDuplicateRanges(allocator: std.mem.Allocator) !void {
    const wiz = @import("wizdns");
    const miss: wiz.config.types.TimeRange = .{
        .start_minutes = 0,
        .end_minutes = 1439,
        .timezone = .{ .fixed = 0 },
        .weekdays_mask = 0,
    };
    var other = miss;
    other.timezone = .{ .fixed = 3600 };
    var hit = miss;
    hit.weekdays_mask = null;
    const ranges = [_]wiz.config.types.TimeRange{ miss, other, miss, other, miss, hit };
    try expectCompiled(allocator, .{ .time_range = &ranges }, true, 3);
}
