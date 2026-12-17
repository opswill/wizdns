// Verify signed Gregorian date arithmetic and weekday boundaries.
const std = @import("std");
const tz = @import("wizdns").internals.platform.compat.timekit_tzlib.tzlib;

test "calendar weekdays before epoch stay within the seven day cycle" {
    const weekdays = [_]tz.Weekday{ .fri, .sat, .sun, .mon, .tue, .wed, .thu, .fri };
    for (weekdays, 0..) |expected, i| {
        try std.testing.expectEqual(expected, tz.weekdayFromDays(@as(i64, @intCast(i)) - 6));
    }
    try std.testing.expectEqual(tz.Weekday.wed, tz.weekdayFromDays(std.math.minInt(i64)));
    try std.testing.expectEqual(tz.Weekday.thu, tz.weekdayFromDays(std.math.maxInt(i64)));
}

test "calendar civil dates use floor division for negative eras" {
    const Case = struct { date: tz.Date, days: i64 };
    for ([_]Case{
        .{ .date = .{ .year = 0, .month = .jan, .day = 1 }, .days = -719528 },
        .{ .date = .{ .year = 0, .month = .mar, .day = 1 }, .days = -719468 },
        .{ .date = .{ .year = -400, .month = .mar, .day = 1 }, .days = -865565 },
        .{ .date = .{ .year = 1969, .month = .dec, .day = 31 }, .days = -1 },
        .{ .date = .{ .year = 2000, .month = .feb, .day = 29 }, .days = 11016 },
    }) |case| {
        try std.testing.expectEqual(case.days, tz.daysFromCivil(case.date));
        try std.testing.expectEqualDeep(case.date, try tz.civilFromDays(case.days));
    }
}

test "calendar date conversion preserves full signed year range" {
    for ([_]i32{ std.math.minInt(i32), -401, -400, -399, -1, 0, 1, 1900, 2000, 9999, std.math.maxInt(i32) }) |year| {
        for ([_]tz.Month{ .jan, .feb, .mar, .dec }) |month| {
            const date: tz.Date = .{ .year = year, .month = month, .day = month.lastDay(year) };
            const days = tz.daysFromCivil(date);
            try std.testing.expectEqualDeep(date, try tz.civilFromDays(days));
            if (month == .feb) {
                const march = tz.daysFromCivil(.{ .year = year, .month = .mar, .day = 1 });
                try std.testing.expectEqual(days + 1, march);
            }
        }
    }
}

test "calendar rejects days and seconds outside its year range" {
    for ([_]i64{ std.math.minInt(i64), std.math.maxInt(i64) }) |value| {
        try std.testing.expectError(error.TimeOutOfRange, tz.civilFromDays(value));
        try std.testing.expectError(error.TimeOutOfRange, tz.timeFromEpoch(value));
    }
    const first = tz.daysFromCivil(.{ .year = std.math.minInt(i32), .month = .jan, .day = 1 });
    const last = tz.daysFromCivil(.{ .year = std.math.maxInt(i32), .month = .dec, .day = 31 });
    try std.testing.expectError(error.TimeOutOfRange, tz.civilFromDays(first - 1));
    try std.testing.expectError(error.TimeOutOfRange, tz.civilFromDays(last + 1));
    const zone = try tz.Posix.parse("ABC1");
    try std.testing.expectError(error.Overflow, zone.adjust(std.math.minInt(i64)));
}
