// Rules request match basic tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const types = @import("wizdns").config.types;
const request_match = ti.rules.request_match;

fn minutesFromLocal(local: @import("wizdns").platform.compat.time.LocalTime) u16 {
    return @as(u16, local.hour) * 60 + local.minute;
}

test "rules.request_match: qname prefix enforces domain boundary" {
    const allocator = std.testing.allocator;

    const matcher = types.DomainMatcher{
        .prefix = &[_][]const u8{"api"},
    };

    const m = types.RequestMatch{ .qname = matcher };

    var ctx_ok = request_match.RequestMatchContext{
        .query_domain = "api.example.com",
        .query_domain_lower = "api.example.com",
    };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m, &ctx_ok, allocator));

    var ctx_bad = request_match.RequestMatchContext{
        .query_domain = "apidocs.com",
        .query_domain_lower = "apidocs.com",
    };
    try std.testing.expect(!try request_match.evaluateRequestMatch(&m, &ctx_bad, allocator));
}

test "rules.request_match: qname suffix enforces domain boundary" {
    const allocator = std.testing.allocator;

    const matcher = types.DomainMatcher{
        .suffix = &[_][]const u8{"com"},
    };

    const m = types.RequestMatch{ .qname = matcher };

    var ctx_ok = request_match.RequestMatchContext{
        .query_domain = "example.com",
        .query_domain_lower = "example.com",
    };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m, &ctx_ok, allocator));

    var ctx_bad = request_match.RequestMatchContext{
        .query_domain = "examplecom",
        .query_domain_lower = "examplecom",
    };
    try std.testing.expect(!try request_match.evaluateRequestMatch(&m, &ctx_bad, allocator));
}

test "rules.request_match: qname direct match ignores case and trailing dot" {
    const allocator = std.testing.allocator;

    const m_full = types.RequestMatch{ .qname = .{ .full = &[_][]const u8{"Example.COM."} } };
    var ctx_full = request_match.RequestMatchContext{
        .query_domain = "EXAMPLE.com.",
    };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_full, &ctx_full, allocator));

    const m_suffix = types.RequestMatch{ .qname = .{ .suffix = &[_][]const u8{"COM."} } };
    var ctx_suffix = request_match.RequestMatchContext{
        .query_domain = "Api.Example.COM.",
    };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_suffix, &ctx_suffix, allocator));

    const m_keyword = types.RequestMatch{ .qname = .{ .keyword = &[_][]const u8{"Example"} } };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_keyword, &ctx_suffix, allocator));
}

test "rules.request_match: explicit domain value is independent from query context" {
    const allocator = std.testing.allocator;

    const matcher = types.DomainMatcher{ .full = &[_][]const u8{"target.test"} };
    const query_ctx = request_match.RequestMatchContext{
        .query_domain = "source.test",
        .query_domain_lower = "source.test",
    };

    try std.testing.expect(!try request_match.matchQueryDomain(&matcher, &query_ctx, allocator));
    try std.testing.expect(try request_match.matchDomainValue(&matcher, "TARGET.TEST.", .{}, allocator));
}

test "rules.request_match: mark matches accumulated continue marks" {
    const allocator = std.testing.allocator;

    var marks: request_match.MarkList = .empty;
    defer marks.deinit(allocator);
    try marks.append(allocator, "m1");

    const m = types.RequestMatch{ .mark = "m1" };
    var ctx = request_match.RequestMatchContext{ .marks = &marks };

    try std.testing.expect(try request_match.evaluateRequestMatch(&m, &ctx, allocator));
}

test "rules.request_match: qtype matches configured query types" {
    const allocator = std.testing.allocator;

    const m = types.RequestMatch{ .qtype = &[_][]const u8{ "A", "AAAA" } };

    var ctx = request_match.RequestMatchContext{
        .query_type = 1,
    };

    try std.testing.expect(try request_match.evaluateRequestMatch(&m, &ctx, allocator));
}

test "rules.request_match: time_range typical scenarios" {
    const allocator = std.testing.allocator;
    const timekit = @import("wizdns").platform.compat.time;

    const local = try timekit.getLocalTimeAtEpochSeconds(timekit.epochSeconds());
    const cur = minutesFromLocal(local);

    const m_ok = types.RequestMatch{ .time_range = &.{.{
        .start_minutes = (cur + 1439) % 1440,
        .end_minutes = (cur + 1) % 1440,
    }} };
    var ctx = request_match.RequestMatchContext{};
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_ok, &ctx, allocator));

    const m_bad = types.RequestMatch{ .time_range = &.{.{
        .start_minutes = (cur + 120) % 1440,
        .end_minutes = (cur + 180) % 1440,
    }} };
    try std.testing.expect(!try request_match.evaluateRequestMatch(&m_bad, &ctx, allocator));

    const wd = timekit.getWeekday(local.year, local.month, local.day);
    const other_wd: u8 = if (wd == 1) 2 else 1;

    const m_wd_ok = types.RequestMatch{ .time_range = &.{.{
        .start_minutes = 0,
        .end_minutes = 1439,
        .weekdays_mask = @as(u8, 1) << @as(u3, @intCast(wd - 1)),
    }} };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_wd_ok, &ctx, allocator));

    const m_wd_bad = types.RequestMatch{ .time_range = &.{.{
        .start_minutes = 0,
        .end_minutes = 1439,
        .weekdays_mask = @as(u8, 1) << @as(u3, @intCast(other_wd - 1)),
    }} };
    try std.testing.expect(!try request_match.evaluateRequestMatch(&m_wd_bad, &ctx, allocator));

    const today = timekit.dateToInt(local.year, local.month, local.day);
    const m_date_ok = types.RequestMatch{ .time_range = &.{.{
        .start_minutes = 0,
        .end_minutes = 1439,
        .date_range = .{ .start_date = today, .end_date = today },
    }} };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_date_ok, &ctx, allocator));

    const m_date_bad = types.RequestMatch{ .time_range = &.{.{
        .start_minutes = 0,
        .end_minutes = 1439,
        .date_range = .{ .start_date = 19700101, .end_date = 19700101 },
    }} };
    try std.testing.expect(!try request_match.evaluateRequestMatch(&m_date_bad, &ctx, allocator));

    const tz = "UTC+08:00";
    const local_tz = try (try timekit.Timezone.init(std.testing.allocator, tz)).localAt(timekit.epochSeconds());
    const cur_tz = minutesFromLocal(local_tz);
    const m_tz_ok = types.RequestMatch{ .time_range = &.{.{
        .start_minutes = (cur_tz + 1438) % 1440,
        .end_minutes = (cur_tz + 2) % 1440,
        .timezone = try timekit.Timezone.init(allocator, tz),
    }} };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_tz_ok, &ctx, allocator));
}
