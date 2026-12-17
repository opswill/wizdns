// config/time_config.zig - time_range match config parsing

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const platform = @import("../platform/mod.zig");

const SCOPE = "config.parser";

/// 解析时间范围数组
pub fn parseTimeRanges(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) ![]const types.TimeRange {
    const arr = switch (val) {
        .array => |a| a,
        else => {
            common.reportLoadError(SCOPE, path, "time_range 必须是数组", .{});
            return error.InvalidTimeRangeFormat;
        },
    };

    if (arr.items.len == 0) {
        common.reportLoadError(SCOPE, path, "time_range 数组不能为空", .{});
        return error.EmptyTimeRangeArray;
    }

    var ranges = try allocator.alloc(types.TimeRange, arr.items.len);
    var initialized: usize = 0;
    errdefer {
        for (ranges[0..initialized]) |range| range.timezone.deinit();
        allocator.free(ranges);
    }

    for (arr.items, 0..) |item, i| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const item_path = common.formatIndexPath(&pbuf, path, "[{d}]", .{i});
        ranges[i] = try parseTimeRange(item, allocator, item_path);
        initialized += 1;
    }

    return ranges;
}

fn parseTimeRange(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.TimeRange {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "时间范围必须是对象", .{});
            return error.InvalidTimeRangeFormat;
        },
    };
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "start_time", "end_time", "weekdays", "date_range", "timezone" }, "time_range");

    const start_time = obj.get("start_time") orelse {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "start_time", .{}), "start_time 是必填字段", .{});
        return error.MissingRequiredField;
    };
    const start_time_str = switch (start_time) {
        .string => |s| s,
        else => {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "start_time", .{}), "必须是字符串", .{});
            return error.InvalidTimeFormat;
        },
    };
    const start_minutes = try parseTimeMinutes(start_time_str, path, "start_time");

    const end_time = obj.get("end_time") orelse {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "end_time", .{}), "end_time 是必填字段", .{});
        return error.MissingRequiredField;
    };
    const end_time_str = switch (end_time) {
        .string => |s| s,
        else => {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "end_time", .{}), "必须是字符串", .{});
            return error.InvalidTimeFormat;
        },
    };
    const end_minutes = try parseTimeMinutes(end_time_str, path, "end_time");

    var range: types.TimeRange = .{
        .start_minutes = start_minutes,
        .end_minutes = end_minutes,
    };

    if (obj.get("weekdays")) |wd_val| {
        range.weekdays_mask = switch (wd_val) {
            .array => try parseWeekdaysMask(wd_val.array, path),
            else => {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "weekdays", .{}), "必须是数组", .{});
                return error.InvalidWeekdaysFormat;
            },
        };
    }

    if (obj.get("date_range")) |dr_val| {
        try parseDateRange(&range, dr_val, path);
    }

    if (obj.get("timezone")) |tz_val| {
        const timezone = switch (tz_val) {
            .string => |s| s,
            else => {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "timezone", .{}), "必须是字符串", .{});
                return error.InvalidTimezoneFormat;
            },
        };

        range.timezone = platform.compat.time.Timezone.init(allocator, timezone) catch |err| {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "timezone", .{}), "加载时区失败: {s}", .{@errorName(err)});
            return err;
        };
    }

    return range;
}

fn parseWeekdaysMask(arr: std.json.Array, path: []const u8) !u8 {
    if (arr.items.len == 0) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "weekdays", .{}), "weekdays 数组不能为空", .{});
        return error.InvalidWeekdaysFormat;
    }

    var mask: u8 = 0;
    for (arr.items) |item| {
        const num = switch (item) {
            .integer => |n| n,
            .number_string => |s| std.fmt.parseInt(i64, s, 10) catch {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "weekdays", .{}), "数组元素必须是数字（1-7）", .{});
                return error.InvalidWeekdaysFormat;
            },
            else => {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "weekdays", .{}), "数组元素必须是数字（1-7）", .{});
                return error.InvalidWeekdaysFormat;
            },
        };

        if (num < 1 or num > 7) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "weekdays", .{}), "星期几必须在 1-7 之间（1=周一，7=周日）", .{});
            return error.InvalidWeekdaysValue;
        }

        const bit = @as(u8, 1) << @as(u3, @intCast(num - 1));
        if (mask & bit != 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "weekdays", .{}), "星期几不能重复", .{});
            return error.InvalidWeekdaysValue;
        }
        mask |= bit;
    }
    return mask;
}

fn parseDateRange(range: *types.TimeRange, val: std.json.Value, path: []const u8) !void {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "date_range", .{}), "date_range 必须是对象", .{});
            return error.InvalidDateRangeFormat;
        },
    };
    var dr_path_buf: [common.MAX_PATH_BUF]u8 = undefined;
    try common.requireOnlyKnownFields(SCOPE, obj, common.formatPath(&dr_path_buf, path, "date_range", .{}), .{ "start_date", "end_date" }, "date_range");

    const start_val = obj.get("start_date") orelse {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "date_range.start_date", .{}), "date_range.start_date 是必填字段", .{});
        return error.MissingRequiredField;
    };
    const end_val = obj.get("end_date") orelse {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "date_range.end_date", .{}), "date_range.end_date 是必填字段", .{});
        return error.MissingRequiredField;
    };

    const start_str = switch (start_val) {
        .string => |s| s,
        else => {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "date_range.start_date", .{}), "必须是字符串", .{});
            return error.InvalidDateFormat;
        },
    };
    const end_str = switch (end_val) {
        .string => |s| s,
        else => {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "date_range.end_date", .{}), "必须是字符串", .{});
            return error.InvalidDateFormat;
        },
    };

    const start_date = try parseDate(start_str, path, "date_range.start_date");
    const end_date = try parseDate(end_str, path, "date_range.end_date");

    if (start_date > end_date) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "date_range", .{}), "start_date 必须早于或等于 end_date", .{});
        return error.InvalidDateRange;
    }

    range.date_range = .{
        .start_date = start_date,
        .end_date = end_date,
    };
}

fn parseTimeMinutes(value: []const u8, path: []const u8, comptime field: []const u8) !u16 {
    return platform.compat.time.parseTimeToMinutes(value) catch {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, field, .{}), "时间必须是 00:00-23:59 范围内的 HH:MM", .{});
        return error.InvalidTimeFormat;
    };
}

fn parseDate(value: []const u8, path: []const u8, comptime field: []const u8) !u32 {
    return platform.compat.time.parseDateToInt(value) catch {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, field, .{}), "日期必须是有效的 YYYY-MM-DD", .{});
        return error.InvalidDateFormat;
    };
}
