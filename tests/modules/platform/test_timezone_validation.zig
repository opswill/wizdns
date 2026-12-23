// Verify TZif arithmetic boundaries and mandatory data field validation.
const std = @import("std");
const tzlib = @import("wizdns").internals.platform.compat.timekit_tzlib.tzlib;

fn header(version: u8, counts: [6]u32) [44]u8 {
    var bytes = @as([44]u8, @splat(0));
    @memcpy(bytes[0..4], "TZif");
    bytes[4] = version;
    for (counts, 0..) |count, i| {
        std.mem.writeInt(u32, bytes[20 + i * 4 ..][0..4], count, .big);
    }
    return bytes;
}

fn expectMalformed(bytes: []const u8) !void {
    var reader = std.Io.Reader.fixed(bytes);
    if (tzlib.TZInfo.parse(std.testing.allocator, &reader)) |zone| {
        zone.deinit();
        return error.ExpectedMalformed;
    } else |err| {
        try std.testing.expectEqual(error.Malformed, err);
    }
}

test "TZif oversized legacy block counts fail without overflow" {
    for (0..6) |index| {
        var counts = [_]u32{ 0, 0, 0, 0, 1, 4 };
        counts[index] = std.math.maxInt(u32);
        const bytes = header('2', counts);
        var reader = std.Io.Reader.fixed(&bytes);
        try std.testing.expectError(error.BadHeader, tzlib.TZInfo.parse(std.testing.allocator, &reader));
    }
}

test "TZif rejects forbidden UTC offset and nonboolean indicators" {
    var bytes = @as([56]u8, @splat(0));
    @memcpy(bytes[0..44], &header(0, .{ 1, 1, 0, 0, 1, 4 }));
    @memcpy(bytes[50..54], "UTC\x00");
    std.mem.writeInt(i32, bytes[44..48], std.math.minInt(i32), .big);
    try expectMalformed(&bytes);
    std.mem.writeInt(i32, bytes[44..48], 0, .big);
    for ([_]usize{ 48, 54, 55 }) |index| {
        for ([_]u8{ 2, 255 }) |invalid| {
            bytes[index] = invalid;
            try expectMalformed(&bytes);
        }
        bytes[index] = 0;
    }
    bytes[55] = 1;
    try expectMalformed(&bytes);
    bytes[54] = 1;
    var reader = std.Io.Reader.fixed(&bytes);
    const zone = try tzlib.TZInfo.parse(std.testing.allocator, &reader);
    zone.deinit();
}

fn leapFile(correction: i32) [70]u8 {
    var bytes = @as([70]u8, @splat(0));
    @memcpy(bytes[0..44], &header(0, .{ 0, 0, 2, 0, 1, 4 }));
    @memcpy(bytes[50..54], "UTC\x00");
    std.mem.writeInt(i32, bytes[54..58], 1, .big);
    std.mem.writeInt(i32, bytes[58..62], 1, .big);
    std.mem.writeInt(i32, bytes[62..66], 3_000_000, .big);
    std.mem.writeInt(i32, bytes[66..70], correction, .big);
    return bytes;
}

test "TZif rejects extreme leap corrections without signed overflow" {
    for ([_]i32{ std.math.maxInt(i32), std.math.minInt(i32), 1, -1 }) |correction| {
        const bytes = leapFile(correction);
        try expectMalformed(&bytes);
    }
    for ([_]i32{ 0, 2 }) |correction| {
        const bytes = leapFile(correction);
        var reader = std.Io.Reader.fixed(&bytes);
        const zone = try tzlib.TZInfo.parse(std.testing.allocator, &reader);
        zone.deinit();
    }
}

test "configured IANA names require a region and share zone file path checks" {
    const time = @import("wizdns").platform.compat.time;
    try std.testing.expect(tzlib.isSafeZoneName("UTC"));
    try std.testing.expect(!time.isSafeIanaName("UTC"));
    try std.testing.expect(time.isSafeIanaName("Etc/GMT+1"));
    for ([_][]const u8{ "", "/UTC", "Etc/", "Etc//UTC", "Etc/../UTC", ".hidden/UTC", "Etc/Bad Name" }) |name| {
        try std.testing.expect(!tzlib.isSafeZoneName(name));
        try std.testing.expect(!time.isSafeIanaName(name));
    }
}
