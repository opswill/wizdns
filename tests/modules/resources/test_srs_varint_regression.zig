// SRS unsigned integer bounds and truncated input regression tests.
const std = @import("std");
const reader = @import("wizdns").internals.resources.format.sing_box_reader;

test "srs varint rejects overflow before shifting or advancing past ten bytes" {
    for ([_][]const u8{ &@as([9]u8, @splat('\x80')) ++ "\x02", &@as([10]u8, @splat('\xff')), &@as([10]u8, @splat('\x80')) ++ "\x00" }) |bytes| {
        var input: std.Io.Reader = .fixed(bytes);
        try std.testing.expectError(error.Overflow, reader.readUvarint(&input));
        try std.testing.expectEqual(@as(usize, 10), input.seek);
    }
}

test "srs varint accepts u64 boundaries and reports truncated input" {
    const cases = .{
        .{ "\x00", @as(u64, 0) },
        .{ "\x7f", @as(u64, 127) },
        .{ "\x80\x01", @as(u64, 128) },
        .{ &@as([9]u8, @splat('\x80')) ++ "\x01", @as(u64, 1) << 63 },
        .{ &@as([9]u8, @splat('\xff')) ++ "\x01", std.math.maxInt(u64) },
        .{ &@as([9]u8, @splat('\x80')) ++ "\x00", @as(u64, 0) },
    };
    inline for (cases) |case| {
        var input: std.Io.Reader = .fixed(case[0]);
        try std.testing.expectEqual(case[1], try reader.readUvarint(&input));
    }
    for ([_][]const u8{ "", "\x80", &@as([9]u8, @splat('\x80')) }) |bytes| {
        var input: std.Io.Reader = .fixed(bytes);
        try std.testing.expectError(error.EndOfStream, reader.readUvarint(&input));
    }
}

test "srs parser rejects an overflowing rule count" {
    // SRS v1 followed by zlib-compressed bytes: nine 0x80 bytes and 0x02.
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9c, 0x6b, 0x68, 0x80, 0x02, 0x26, 0x00, 0x1b, 0x0c, 0x04, 0x83 };
    try std.testing.expectError(error.Overflow, @import("wizdns").internals.resources.format.sing_box.parse(std.testing.allocator, &content));
}
