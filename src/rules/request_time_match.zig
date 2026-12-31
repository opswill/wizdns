// rules/request_time_match.zig - request time_range matching.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const datetime = @import("../platform/mod.zig").compat.time;

pub const Transition = struct {
    range: *const types.TimeRange,
    slot: u1,
    convert: bool,
};

pub fn compile(items: []const types.TimeRange, allocator: std.mem.Allocator, transitions: *std.ArrayList(Transition)) !void {
    var last: [2]?*const types.TimeRange = .{ null, null };
    var slot: u1 = 0;
    for (items) |*item| {
        const convert = if (last[slot]) |recent| blk: {
            if (recent.timezone.eql(item.timezone)) break :blk false;
            slot ^= 1;
            break :blk if (last[slot]) |prior| !prior.timezone.eql(item.timezone) else true;
        } else true;
        if (!convert) {
            // A cached zone still has the same local time. An identical earlier check already missed.
            const prior = last[slot].?;
            if (prior.start_minutes == item.start_minutes and prior.end_minutes == item.end_minutes and
                prior.weekdays_mask == item.weekdays_mask and std.meta.eql(prior.date_range, item.date_range)) continue;
        }
        try transitions.append(allocator, .{ .range = item, .slot = slot, .convert = convert });
        last[slot] = item;
    }
}

pub fn matches(transitions: []const Transition) !bool {
    if (transitions.len == 0) return false;
    const now = datetime.epochSeconds();
    var cache: [2]LocalSlot = undefined;
    for (transitions) |transition| {
        const value = &cache[transition.slot];
        if (transition.convert) value.* = LocalSlot.init(try transition.range.timezone.localAt(now));
        if (value.matches(transition.range)) return true;
    }
    return false;
}

const LocalSlot = struct {
    local: datetime.LocalTime,
    date: u32,
    minutes: u16,
    weekday_bit: u8 = 0,

    fn init(local: datetime.LocalTime) LocalSlot {
        return .{
            .local = local,
            .date = datetime.dateToInt(local.year, local.month, local.day),
            .minutes = @as(u16, local.hour) * 60 + local.minute,
        };
    }

    inline fn matches(self: *LocalSlot, range: *const types.TimeRange) bool {
        if (range.date_range) |dr| {
            if (self.date < dr.start_date or self.date > dr.end_date) return false;
        }
        if (range.weekdays_mask) |mask| {
            if (self.weekday_bit == 0) {
                const day = datetime.getWeekday(self.local.year, self.local.month, self.local.day);
                self.weekday_bit = @as(u8, 1) << @intCast(day - 1);
            }
            if ((mask & self.weekday_bit) == 0) return false;
        }
        if (range.start_minutes > range.end_minutes)
            return self.minutes >= range.start_minutes or self.minutes <= range.end_minutes;
        return self.minutes >= range.start_minutes and self.minutes <= range.end_minutes;
    }
};
