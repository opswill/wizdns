// resources/source/duration.zig - remote resource interval and timeout parsing
const std = @import("std");

const DurationParseError = error{InvalidDuration};
pub const DEFAULT_TIMEOUT_MS: u64 = 30 * std.time.ms_per_s;

fn parseUnitValue(comptime T: type, text: []const u8, comptime units: anytype) DurationParseError!T {
    if (text.len < 2) return error.InvalidDuration;

    const num_str = text[0 .. text.len - 1];
    const unit = text[text.len - 1];
    for (num_str) |ch| {
        if (!std.ascii.isDigit(ch)) return error.InvalidDuration;
    }
    const num = std.fmt.parseInt(T, num_str, 10) catch return error.InvalidDuration;

    inline for (units) |entry| {
        if (unit == entry.suffix) {
            return std.math.mul(T, num, entry.multiplier) catch error.InvalidDuration;
        }
    }

    return error.InvalidDuration;
}

pub fn parseIntervalSeconds(interval_str: []const u8) !i64 {
    if (std.mem.eql(u8, interval_str, "0")) return 0;

    return parseUnitValue(i64, interval_str, .{
        .{ .suffix = 's', .multiplier = @as(i64, 1) },
        .{ .suffix = 'm', .multiplier = @as(i64, 60) },
        .{ .suffix = 'h', .multiplier = @as(i64, 3600) },
        .{ .suffix = 'd', .multiplier = @as(i64, 86400) },
    }) catch return error.InvalidInterval;
}

pub fn parseTimeoutMilliseconds(timeout_str: []const u8) !u64 {
    const ms = parseUnitValue(u64, timeout_str, .{
        .{ .suffix = 's', .multiplier = @as(u64, 1000) },
        .{ .suffix = 'm', .multiplier = @as(u64, 60 * 1000) },
    }) catch return error.InvalidTimeout;
    if (ms == 0) return error.InvalidTimeout;
    return ms;
}
