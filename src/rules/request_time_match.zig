// rules/request_time_match.zig - request time_range matching.

const types = @import("../config/mod.zig").types;
const platform = @import("../platform/mod.zig");

pub fn matchTimeRange(ranges: []const types.TimeRange) !bool {
    const datetime = platform.compat.time;

    if (ranges.len == 0) return false;
    const common_timezone = ranges[0].timezone;
    var same_timezone = true;
    for (ranges[1..]) |range| {
        if (!common_timezone.eql(range.timezone)) {
            same_timezone = false;
            break;
        }
    }

    const now = datetime.epochSeconds();
    if (same_timezone) {
        const local = try common_timezone.localAt(now);
        for (ranges) |range| {
            if (matchSingleTimeRange(&range, local)) {
                return true;
            }
        }
        return false;
    } else {
        for (ranges) |range| {
            const local = try range.timezone.localAt(now);
            if (matchSingleTimeRange(&range, local)) {
                return true;
            }
        }
        return false;
    }
}

fn matchSingleTimeRange(range: *const types.TimeRange, local: platform.compat.time.LocalTime) bool {
    const datetime = platform.compat.time;

    if (range.date_range) |dr| {
        const current_date = datetime.dateToInt(local.year, local.month, local.day);
        if (current_date < dr.start_date or current_date > dr.end_date) {
            return false;
        }
    }

    if (range.weekdays_mask) |mask| {
        const current_weekday = datetime.getWeekday(local.year, local.month, local.day);
        const bit = @as(u8, 1) << @as(u3, @intCast(current_weekday - 1));
        if ((mask & bit) == 0) return false;
    }

    const current_minutes = @as(u16, local.hour) * 60 + local.minute;

    if (range.start_minutes > range.end_minutes) {
        if (current_minutes < range.start_minutes and current_minutes > range.end_minutes) {
            return false;
        }
    } else {
        if (current_minutes < range.start_minutes or current_minutes > range.end_minutes) {
            return false;
        }
    }

    return true;
}
