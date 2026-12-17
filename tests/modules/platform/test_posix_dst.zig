// Verify POSIX timezone daylight-saving transitions and calendar rule boundaries.
const std = @import("std");
const tz = @import("wizdns").internals.platform.compat.timekit_tzlib.tzlib;

fn epoch(year: i32, month: tz.Month, day: u5, hour: i64) i64 {
    return tz.daysFromCivil(.{ .year = year, .month = month, .day = day }) * 86400 + hour * 3600;
}

fn expectDst(zone: tz.Posix, timestamp: i64, dst: bool, offset: i64) !void {
    const actual = try zone.adjust(timestamp);
    try std.testing.expectEqual(dst, actual.is_dst);
    try std.testing.expectEqual(timestamp + offset, actual.timestamp);
}

test "POSIX DST northern end uses daylight offset" {
    const zone = try tz.Posix.parse("EST5EDT,M3.2.0,M11.1.0");
    const start = epoch(2024, .mar, 10, 7);
    const end = epoch(2024, .nov, 3, 6);
    try expectDst(zone, start - 1, false, -18000);
    try expectDst(zone, start, true, -14400);
    try expectDst(zone, end - 1, true, -14400);
    try expectDst(zone, end, false, -18000);
}

test "POSIX DST southern season crosses year boundary" {
    const zone = try tz.Posix.parse("AEST-10AEDT,M10.1.0,M4.1.0/3");
    try expectDst(zone, epoch(2024, .jan, 1, 0), true, 39600);
    try expectDst(zone, epoch(2024, .jul, 1, 0), false, 36000);
    const end = epoch(2024, .apr, 6, 16);
    const start = epoch(2024, .oct, 5, 16);
    try expectDst(zone, end - 1, true, 39600);
    try expectDst(zone, end, false, 36000);
    try expectDst(zone, start - 1, false, 36000);
    try expectDst(zone, start, true, 39600);
}

test "POSIX DST last weekday includes final day of month" {
    const zone = try tz.Posix.parse("GMT0BST,M3.5.0/1,M10.5.0/2");
    const start = epoch(2024, .mar, 31, 1);
    const end = epoch(2021, .oct, 31, 1);
    try expectDst(zone, start - 1, false, 0);
    try expectDst(zone, start, true, 3600);
    try expectDst(zone, end - 1, true, 3600);
    try expectDst(zone, end, false, 0);
}

test "POSIX DST Julian rules distinguish leap days and zero based days" {
    const julian = try tz.Posix.parse("STD0DST,J60/0,J61/0");
    const ordinal = try tz.Posix.parse("STD0DST,59/0,60/0");
    const march = epoch(2024, .mar, 1, 0);
    const february = epoch(2024, .feb, 29, 0);
    try expectDst(julian, march - 1, false, 0);
    try expectDst(julian, march, true, 3600);
    try expectDst(julian, march + 86400 - 3600, false, 0);
    try expectDst(ordinal, february - 1, false, 0);
    try expectDst(ordinal, february, true, 3600);
    try expectDst(ordinal, march - 3600, false, 0);
}

test "POSIX DST explicit half hour shift and last weekday in fourth week" {
    const zone = try tz.Posix.parse("STD0DST-0:30,M2.5.0/0,M3.1.0/0");
    const start = epoch(2024, .feb, 25, 0);
    const end = epoch(2024, .mar, 3, 0) - 1800;
    try expectDst(zone, start - 1, false, 0);
    try expectDst(zone, start, true, 1800);
    try expectDst(zone, end - 1, true, 1800);
    try expectDst(zone, end, false, 0);
}

test "TZif footer applies southern and adjacent year daylight rules" {
    const header = "TZif2" ++ &@as([15]u8, @splat('\x00')) ++ &@as([16]u8, @splat('\x00')) ++
        "\x00\x00\x00\x01" ++ "\x00\x00\x00\x04";
    const block = &@as([6]u8, @splat('\x00')) ++ "UTC\x00";
    const cases = .{
        .{ "AEST-10AEDT,M10.1.0,M4.1.0/3", epoch(2040, .jan, 1, 0), 39600, "AEDT" },
        .{ "STD0DST,J1/-2,J180/0", epoch(2039, .dec, 31, 23), 3600, "DST" },
        .{ "STD0DST,J180/0,J365/50", epoch(2040, .jan, 1, 0), 3600, "DST" },
    };
    inline for (cases) |case| {
        var reader = std.Io.Reader.fixed(header ++ block ++ header ++ block ++ "\n" ++ case[0] ++ "\n");
        const zone = try tz.TZInfo.parse(std.testing.allocator, &reader);
        defer zone.deinit();
        const result = try zone.adjust(case[1]);
        try std.testing.expect(result.is_dst);
        try std.testing.expectEqual(case[1] + case[2], result.timestamp);
        try std.testing.expectEqualStrings(case[3], result.designation);
    }
}

test "POSIX DST transition times can spill into adjacent years" {
    const early = try tz.Posix.parse("STD0DST,J1/-2,J180/0");
    const early_start = epoch(2023, .dec, 31, 22);
    try expectDst(early, early_start - 1, false, 0);
    try expectDst(early, early_start, true, 3600);
    try expectDst(early, epoch(2024, .jan, 1, 0), true, 3600);

    const late = try tz.Posix.parse("STD0DST,J180/0,J365/50");
    const late_end = epoch(2025, .jan, 2, 1);
    try expectDst(late, epoch(2025, .jan, 1, 0), true, 3600);
    try expectDst(late, late_end - 1, true, 3600);
    try expectDst(late, late_end, false, 0);
}

test "POSIX all year DST has no standard time gap at New Year" {
    for ([_][]const u8{ "EST5EDT,0/0,J365/25", "XXX3EDT4,0/0,J365/23" }) |value| {
        const zone = try tz.Posix.parse(value);
        for ([_]i32{ 2023, 2024, 2025 }) |year| {
            const boundary = epoch(year, .jan, 1, 0) + zone.std_offset;
            for ([_]i64{ -86400, -1, 0, 1, 86400 }) |delta| {
                try expectDst(zone, boundary + delta, true, -14400);
            }
        }
    }
}
