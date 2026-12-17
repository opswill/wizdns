// Verify TZif transition selection and malformed transition ordering.
const std = @import("std");
const tzlib = @import("wizdns").internals.platform.compat.timekit_tzlib.tzlib;

fn u32be(comptime value: u32) [4]u8 {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    return bytes;
}

fn legacyZone(comptime times: []const u8, comptime indices: []const u8) []const u8 {
    const header = comptime "TZif\x00" ++ &@as([15]u8, @splat('\x00')) ++ &@as([12]u8, @splat('\x00')) ++
        u32be(indices.len) ++ u32be(2) ++ u32be(8);
    const types = comptime u32be(0) ++ "\x00\x00" ++ u32be(3600) ++ "\x01\x04";
    return comptime header ++ times ++ indices ++ types ++ "STD\x00DST\x00";
}

test "TZif uses type zero before first transition and selects interval boundaries" {
    var reader = std.Io.Reader.fixed(legacyZone(
        &(u32be(100) ++ u32be(200) ++ u32be(300)),
        "\x01\x00\x01",
    ));
    const zone = try tzlib.TZInfo.parse(std.testing.allocator, &reader);
    defer zone.deinit();
    const Case = struct { timestamp: i64, offset: i64 };
    for ([_]Case{
        .{ .timestamp = -1, .offset = 0 },
        .{ .timestamp = 99, .offset = 0 },
        .{ .timestamp = 100, .offset = 3600 },
        .{ .timestamp = 199, .offset = 3600 },
        .{ .timestamp = 200, .offset = 0 },
        .{ .timestamp = 299, .offset = 0 },
        .{ .timestamp = 300, .offset = 3600 },
        .{ .timestamp = 400, .offset = 3600 },
    }) |case| {
        const actual = try zone.adjust(case.timestamp);
        try std.testing.expectEqual(case.timestamp + case.offset, actual.timestamp);
        try std.testing.expectEqual(case.offset != 0, actual.is_dst);
        try std.testing.expectEqualStrings(if (case.offset == 0) "STD" else "DST", actual.designation);
    }
}

test "TZif without transitions uses type zero" {
    var reader = std.Io.Reader.fixed(legacyZone("", ""));
    const zone = try tzlib.TZInfo.parse(std.testing.allocator, &reader);
    defer zone.deinit();
    for ([_]i64{ -1, 0, 1 }) |timestamp| {
        const actual = try zone.adjust(timestamp);
        try std.testing.expectEqual(timestamp, actual.timestamp);
        try std.testing.expectEqualStrings("STD", actual.designation);
        try std.testing.expect(!actual.is_dst);
    }
}

test "TZif rejects duplicate and descending transitions" {
    inline for (.{ 100, 99 }) |second| {
        var reader = std.Io.Reader.fixed(legacyZone(
            &(u32be(100) ++ u32be(second)),
            "\x00\x01",
        ));
        if (tzlib.TZInfo.parse(std.testing.allocator, &reader)) |zone| {
            zone.deinit();
            return error.ExpectedMalformed;
        } else |err| {
            try std.testing.expectEqual(error.Malformed, err);
        }
    }
}
