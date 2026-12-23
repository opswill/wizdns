// Verify TZif footer ownership on parse errors and allocation failures.

const std = @import("std");
const tzlib = @import("wizdns").internals.platform.compat.timekit_tzlib.tzlib;

fn zoneFile(comptime version: []const u8, comptime footer: []const u8) []const u8 {
    const header = "TZif" ++ version ++ &@as([15]u8, @splat('\x00')) ++
        &@as([16]u8, @splat('\x00')) ++ "\x00\x00\x00\x01" ++ "\x00\x00\x00\x04";
    const block = &@as([6]u8, @splat('\x00')) ++ "UTC\x00";
    return header ++ block ++ header ++ block ++ "\n" ++ footer ++ "\n";
}

test "TZif rejects invalid footer without leaking its copy" {
    inline for (.{ "2", "3" }) |version| {
        var reader = std.Io.Reader.fixed(zoneFile(version, "<unterminated"));
        try std.testing.expectError(error.InvalidPosix, tzlib.TZInfo.parse(std.testing.allocator, &reader));
    }
}

fn parseAndRelease(allocator: std.mem.Allocator) !void {
    var reader = std.Io.Reader.fixed(zoneFile("2", "UTC0"));
    const zone = try tzlib.TZInfo.parse(allocator, &reader);
    defer zone.deinit();
    const adjusted = try zone.adjust(0);
    try std.testing.expectEqual(@as(i64, 0), adjusted.timestamp);
    try std.testing.expectEqualStrings("UTC", adjusted.designation);
}

test "TZif releases owned data after success or allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, parseAndRelease, .{});
}

test "TZif without transitions or footer uses type zero in version 2 and 3" {
    inline for (.{ "2", "3" }) |version| {
        var reader = std.Io.Reader.fixed(zoneFile(version, ""));
        const zone = try tzlib.TZInfo.parse(std.testing.allocator, &reader);
        defer zone.deinit();
        const actual = try zone.adjust(-1);
        try std.testing.expectEqual(@as(i64, -1), actual.timestamp);
        try std.testing.expectEqualStrings("UTC", actual.designation);
    }
}

test "TZif requires the closing newline even after a valid POSIX rule" {
    inline for (.{ "2", "3" }) |version| {
        const bytes = zoneFile(version, "UTC0");
        var reader = std.Io.Reader.fixed(bytes[0 .. bytes.len - 1]);
        try std.testing.expectError(error.Malformed, tzlib.TZInfo.parse(std.testing.allocator, &reader));
    }
}
