// Platform timekit helpers tests.

const std = @import("std");
const timekit = @import("wizdns").platform.compat.time;

test "timekit.pollTimeoutMs rounds up and clamps" {
    try std.testing.expectEqual(@as(i32, 0), timekit.pollTimeoutMs(0));
    try std.testing.expectEqual(@as(i32, 1), timekit.pollTimeoutMs(1));
    try std.testing.expectEqual(@as(i32, 2), timekit.pollTimeoutMs(std.time.ns_per_ms + 1));
    try std.testing.expectEqual(std.math.maxInt(i32), timekit.pollTimeoutMs(std.math.maxInt(u64)));
}

test "timekit.parseDateToInt parses YYYY-MM-DD" {
    try std.testing.expectEqual(@as(u32, 20240229), try timekit.parseDateToInt("2024-02-29"));
    try std.testing.expectError(error.InvalidDateFormat, timekit.parseDateToInt("2024/02/29"));
    try std.testing.expectError(error.InvalidDateFormat, timekit.parseDateToInt("2024-2-29"));
    try std.testing.expectError(error.InvalidDateFormat, timekit.parseDateToInt("abcd-ef-gh"));
    try std.testing.expectError(error.InvalidDateFormat, timekit.parseDateToInt("2023-02-29"));
    try std.testing.expectError(error.InvalidDateFormat, timekit.parseDateToInt("2024-04-31"));
}

test "timekit.isLeapYear basic cases" {
    try std.testing.expect(timekit.isLeapYear(2000));
    try std.testing.expect(!timekit.isLeapYear(1900));
    try std.testing.expect(timekit.isLeapYear(2024));
    try std.testing.expect(!timekit.isLeapYear(2023));
}

test "timekit.getWeekday known dates" {
    // 1970-01-01 是周四；约定：1=周一 ... 7=周日。
    try std.testing.expectEqual(@as(u8, 4), timekit.getWeekday(1970, 1, 1));

    // 2024-02-29 是周四。
    try std.testing.expectEqual(@as(u8, 4), timekit.getWeekday(2024, 2, 29));
}

test "timekit.daysFromEpoch monotonic sanity" {
    const d0 = timekit.daysFromEpoch(1970, 1, 1);
    const d1 = timekit.daysFromEpoch(1970, 1, 2);
    try std.testing.expectEqual(d0 + 1, d1);
}

test "timekit.formatEpochSecondsLocal includes current timezone suffix" {
    var buf: [64]u8 = undefined;
    const formatted = try timekit.formatEpochSecondsLocal(&buf, 1_710_000_000);

    const offset_seconds = timekit.getTimezoneOffsetSeconds();
    var suffix_buf: [16]u8 = undefined;
    const suffix = try timekit.formatTimezoneOffset(&suffix_buf, offset_seconds);

    try std.testing.expect(std.mem.findScalar(u8, formatted, ' ') != null);
    try std.testing.expect(formatted[0] != '+');
    try std.testing.expect(std.mem.find(u8, formatted, "UTC") == null);
    try std.testing.expect(std.mem.endsWith(u8, formatted, suffix));
}

test "timekit: fixed width time fields accept decimal digits only" {
    for ([_][]const u8{ "+1:00", "-0:00", "1_:00", "00:+1", "00:1_", "ab:00" }) |value| {
        try std.testing.expectError(error.InvalidTimeFormat, timekit.parseTimeToMinutes(value));
    }
    for ([_][]const u8{ "2024-+1-01", "2024-1_-01", "2024-01-+1", "2024-01-1_" }) |value| {
        try std.testing.expectError(error.InvalidDateFormat, timekit.parseDateToInt(value));
    }
    for ([_][]const u8{ "UTC++1:00", "UTC+-0:00", "UTC+1_:00", "UTC+00:+1", "GMT-00:1_" }) |value| {
        try std.testing.expectError(error.InvalidTimezoneFormat, timekit.validateTimezoneConfigSyntax(value));
    }
    try std.testing.expectEqual(@as(u16, 0), try timekit.parseTimeToMinutes("00:00"));
    try std.testing.expectEqual(@as(u16, 1439), try timekit.parseTimeToMinutes("23:59"));
    for ([_][]const u8{ "UTC", "GMT", "UTC+00:00", "UTC-23:59", "GMT+08:00" }) |value| {
        try timekit.validateTimezoneConfigSyntax(value);
    }
}

test "timekit fixed offsets convert seconds across date boundaries" {
    try std.testing.expectEqualDeep(timekit.LocalTime{
        .year = 1970,
        .month = 1,
        .day = 1,
        .hour = 8,
        .minute = 0,
        .second = 0,
    }, try (try timekit.Timezone.init(std.testing.allocator, "UTC+08:00")).localAt(0));
    try std.testing.expectEqualDeep(timekit.LocalTime{
        .year = 1969,
        .month = 12,
        .day = 31,
        .hour = 18,
        .minute = 30,
        .second = 0,
    }, try (try timekit.Timezone.init(std.testing.allocator, "UTC-05:30")).localAt(0));
    try std.testing.expectEqualDeep(timekit.LocalTime{
        .year = 1969,
        .month = 12,
        .day = 31,
        .hour = 23,
        .minute = 59,
        .second = 59,
    }, try (try timekit.Timezone.init(std.testing.allocator, "UTC")).localAt(-1));
}

test "timekit rejects unrepresentable local dates and offset overflow" {
    try std.testing.expectError(error.Overflow, (try timekit.Timezone.init(std.testing.allocator, "UTC+08:00")).localAt(std.math.maxInt(i64)));
    try std.testing.expectError(error.Overflow, (try timekit.Timezone.init(std.testing.allocator, "UTC-08:00")).localAt(std.math.minInt(i64)));
    for ([_]i64{ std.math.minInt(i64), std.math.maxInt(i64) }) |value| {
        try std.testing.expectError(error.TimeOutOfRange, (try timekit.Timezone.init(std.testing.allocator, "UTC")).localAt(value));
    }
    const year_zero = timekit.daysFromEpoch(0, 1, 1) * std.time.s_per_day;
    try std.testing.expectEqual(@as(u32, 0), (try (try timekit.Timezone.init(std.testing.allocator, "UTC")).localAt(year_zero)).year);
    try std.testing.expectError(error.TimeOutOfRange, (try timekit.Timezone.init(std.testing.allocator, "UTC")).localAt(year_zero - 1));
    try std.testing.expectEqual(@as(u32, 0), (try (try timekit.Timezone.init(std.testing.allocator, "UTC+01:00")).localAt(year_zero - 1)).year);
    var buf: [64]u8 = undefined;
    try std.testing.expectError(error.TimeOutOfRange, timekit.formatEpochSecondsLocal(&buf, year_zero - 100 * 366 * std.time.s_per_day));
}

const SystemTimezoneReader = struct {
    result: ?timekit.LocalTime = null,
    failed: bool = false,

    fn run(self: *SystemTimezoneReader) void {
        for (0..128) |_| {
            const local = timekit.getLocalTimeAtEpochSeconds(1_710_000_000) catch {
                self.failed = true;
                return;
            };
            if (self.result) |previous| {
                if (!std.meta.eql(previous, local)) self.failed = true;
            }
            self.result = local;
        }
    }
};

test "timekit system timezone supports concurrent immutable reads" {
    var readers: [4]SystemTimezoneReader = @splat(.{});
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer for (threads[0..started]) |thread| thread.join();
        for (&readers, &threads) |*reader, *thread| {
            thread.* = try std.Thread.spawn(.{}, SystemTimezoneReader.run, .{reader});
            started += 1;
        }
    }
    const expected = try timekit.getLocalTimeAtEpochSeconds(1_710_000_000);
    for (readers) |reader| {
        try std.testing.expect(!reader.failed);
        try std.testing.expectEqualDeep(expected, reader.result.?);
    }
}
