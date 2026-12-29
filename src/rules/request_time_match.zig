// rules/request_time_match.zig - request time_range matching.

const types = @import("../config/mod.zig").types;
const platform = @import("../platform/mod.zig");

pub fn matchTimeRange(ranges: []const types.TimeRange) !bool {
    const datetime = platform.compat.time;

    if (ranges.len == 0) return false;
    const now = datetime.epochSeconds();
    var zone = &ranges[0].timezone;
    var local = try zone.localAt(now);
    // Only reuse conversions within this one clock reading.
    var previous: ?*const datetime.Timezone = null;
    var previous_local: datetime.LocalTime = undefined;
    for (ranges) |*range| {
        if (!zone.eql(range.timezone)) {
            const next = if (previous != null and previous.?.eql(range.timezone))
                previous_local
            else
                try range.timezone.localAt(now);
            previous = zone;
            previous_local = local;
            zone = &range.timezone;
            local = next;
        }
        if (matchSingleTimeRange(range, local)) return true;
    }
    return false;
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
        return current_minutes >= range.start_minutes or current_minutes <= range.end_minutes;
    }
    return current_minutes >= range.start_minutes and current_minutes <= range.end_minutes;
}
