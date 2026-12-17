// Verify POSIX timezone grammar, bounded numbers and quoted daylight names.
const std = @import("std");
const tz = @import("wizdns").internals.platform.compat.timekit_tzlib.tzlib;

test "POSIX parser rejects invalid date fields without enum traps" {
    for ([_][]const u8{
        "STD0DST,M13.1.0,M11.1.0", "STD0DST,M0.1.0,M11.1.0",
        "STD0DST,M3.0.0,M11.1.0",  "STD0DST,M3.6.0,M11.1.0",
        "STD0DST,M3.1.7,M11.1.0",  "STD0DST,J0,J365",
        "STD0DST,J366,J365",       "STD0DST,366,365",
        "STD0DST,M+3.1.0,M11.1.0", "STD0DST,M3.1_.0,M11.1.0",
    }) |value| {
        try std.testing.expectError(error.InvalidPosix, tz.Posix.parse(value));
    }
}

test "POSIX parser rejects overflowing and malformed time fields" {
    for ([_][]const u8{
        "STD999999999999999999999999999", "STD25",                     "STD0:60", "STD0:00:60",
        "STD+",                           "STD--1",                    "STD1:",   "STD0DST,M3.1.0/168,M11.1.0",
        "STD0DST,M3.1.0/,M11.1.0",        "STD0DST,M3.1.0/2x,M11.1.0",
    }) |value| {
        try std.testing.expectError(error.InvalidPosix, tz.Posix.parse(value));
    }
}

test "POSIX parser consumes complete grammar" {
    for ([_][]const u8{
        "",        "0",               "ST0",                          "<>0",      "<UTC>",                   "UTC0junk",
        "UTC0DST", "UTC0DST,M3.1.0,", "UTC0DST,M3.1.0,M11.1.0,extra", "UTC0,DST", "UTC0 DST,M3.1.0,M11.1.0",
    }) |value| {
        try std.testing.expectError(error.InvalidPosix, tz.Posix.parse(value));
    }
}

test "POSIX parser preserves quoted names offsets and extended transition times" {
    const zone = try tz.Posix.parse("<-03>3<-02>,M3.5.0/-2,M10.5.0/-1");
    try std.testing.expectEqualStrings("-03", zone.std);
    try std.testing.expectEqualStrings("-02", zone.dst.?);
    try std.testing.expectEqual(@as(i64, 10800), zone.std_offset);
    const timestamp = tz.daysFromCivil(.{ .year = 2024, .month = .jul, .day = 1 }) * 86400;
    try std.testing.expectEqual(timestamp - 7200, (try zone.adjust(timestamp)).timestamp);
    for ([_][]const u8{ "UTC0", "<+0530>-5:30", "STD24:59:59", "STD0DST-0:30,J1/-167:59:59,365/167:59:59" }) |value| {
        _ = try tz.Posix.parse(value);
    }
}
