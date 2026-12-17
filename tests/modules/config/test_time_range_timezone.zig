// Verify config-owned timezone loading, mixed-zone conversion, and failure cleanup.
const std = @import("std");
const wizdns = @import("wizdns");
const parser = wizdns.config.parser;
const freeRequestMatch = wizdns.internals.config_match_primitives.freeRequestMatch;
const skip = @import("../../support/core/skip.zig");

fn compileMixed(allocator: std.mem.Allocator, iana: bool) !void {
    const json: []const u8 = if (iana)
        \\{"time_range":[
        \\ {"start_time":"00:00","end_time":"23:59","timezone":"Etc/UTC"},
        \\ {"start_time":"00:00","end_time":"23:59","timezone":"Etc/GMT-8"}
        \\]}
    else
        \\{"time_range":[
        \\ {"start_time":"00:00","end_time":"23:59","timezone":"UTC"},
        \\ {"start_time":"00:00","end_time":"23:59","timezone":"UTC+08:00"}
        \\]}
    ;
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json, .{});
    defer parsed.deinit();
    const match = try parser.parseRequestMatch(parsed.value, allocator, "match");
    defer freeRequestMatch(allocator, &match);
    const first = match.time_range[0].timezone;
    const second = match.time_range[1].timezone;
    try std.testing.expect(!first.eql(second));
    for (0..8) |_| {
        try std.testing.expectEqual(@as(u8, 0), (try first.localAt(0)).hour);
        try std.testing.expectEqual(@as(u8, 8), (try second.localAt(0)).hour);
    }
}

test "config fixed timezone snapshots survive mixed reads and all allocation failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, compileMixed, .{false});
}

test "config IANA timezone snapshots survive mixed reads and all allocation failures" {
    wizdns.platform.compat.time.validateTimezoneConfigSyntax("Etc/UTC") catch {
        return skip.withReason("production timezone configuration does not support IANA zones");
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, compileMixed, .{true});
}

test "config missing timezone releases previously compiled ranges" {
    wizdns.platform.compat.time.validateTimezoneConfigSyntax("Etc/UTC") catch {
        return skip.withReason("production timezone configuration does not support IANA zones");
    };
    const json =
        \\{"time_range":[
        \\ {"start_time":"00:00","end_time":"23:59","timezone":"Etc/UTC"},
        \\ {"start_time":"00:00","end_time":"23:59","timezone":"Etc/WizdnsMissingZoneForRegression"}
        \\]}
    ;
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectError(error.FileNotFound, parser.parseRequestMatch(parsed.value, std.testing.allocator, "match"));
}

test "compiled fixed offsets share semantics without allocations" {
    const Timezone = wizdns.platform.compat.time.Timezone;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    const utc = try Timezone.init(failing.allocator(), "UTC");
    defer utc.deinit();
    const gmt = try Timezone.init(failing.allocator(), "GMT+00:00");
    defer gmt.deinit();
    try std.testing.expect(utc.eql(gmt));
    try std.testing.expect(!utc.eql(.system));
    try std.testing.expectEqual(@as(u32, 1969), (try utc.localAt(-1)).year);
}
