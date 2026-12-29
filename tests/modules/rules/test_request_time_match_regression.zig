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
    try std.testing.expect(try evaluate(&match, &.{}, std.testing.allocator));
    ranges[2].timezone = other.timezone;
    try std.testing.expect(!try evaluate(&match, &.{}, std.testing.allocator));
}
