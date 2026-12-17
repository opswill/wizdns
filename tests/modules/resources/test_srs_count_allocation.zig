// SRS collection counts must not allocate storage before validating an item.
const std = @import("std");
const ti = @import("wizdns").internals;

test "srs truncated rule count does not preallocate untrusted capacity" {
    // SRS v1 with a u64-max rule count and no rule payload.
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9c, 0xfb, 0xff, 0x1f, 0x0a, 0x18, 0x01, 0x35, 0xd5, 0x08, 0xf9 };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.InvalidFormat, ti.resources.format.sing_box.parse(failing.allocator(), &content));
    try std.testing.expect(!failing.has_induced_failure);
}

test "srs truncated IP range count does not preallocate untrusted capacity" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var ranges = std.ArrayList(@import("wizdns").resources.types.AddrRange).empty;
    defer ranges.deinit(failing.allocator());
    var input: std.Io.Reader = .fixed("\x01" ++ &@as([8]u8, @splat('\xff')));
    try std.testing.expectError(error.EndOfStream, ti.resources.format.sing_box_reader.readIPSetToRanges(failing.allocator(), &input, &ranges));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), ranges.items.len);
}

test "srs truncated value lengths do not preallocate untrusted storage" {
    var storage: [10]u8 = undefined;
    var length = std.Io.Writer.fixed(&storage);
    try length.writeLeb128(@as(u64, std.math.maxInt(usize)));
    inline for (.{
        ti.resources.format.sing_box_reader.readVarbinBytes,
        ti.resources.format.sing_box_reader.readVarbinStringSlice,
        ti.resources.format.sing_box_reader.readVarbinU64Slice,
    }) |read| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        var input: std.Io.Reader = .fixed(length.buffered());
        try std.testing.expectError(error.EndOfStream, read(failing.allocator(), &input));
        try std.testing.expect(!failing.has_induced_failure);
    }
}

fn readValues(allocator: std.mem.Allocator) !void {
    const reader = ti.resources.format.sing_box_reader;
    var input: std.Io.Reader = .fixed("\x03foo\x02\x00\x03bar\x02" ++ &@as([7]u8, @splat('\x00')) ++ "\x01" ++ &@as([8]u8, @splat('\xff')) ++ "\x7f");
    const bytes = try reader.readVarbinBytes(allocator, &input);
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("foo", bytes);
    const strings = try reader.readVarbinStringSlice(allocator, &input);
    defer {
        for (strings) |item| allocator.free(item);
        allocator.free(strings);
    }
    try std.testing.expectEqual(@as(usize, 2), strings.len);
    try std.testing.expectEqualStrings("", strings[0]);
    try std.testing.expectEqualStrings("bar", strings[1]);
    const words = try reader.readVarbinU64Slice(allocator, &input);
    defer allocator.free(words);
    try std.testing.expectEqualSlices(u64, &.{ 1, std.math.maxInt(u64) }, words);
    try std.testing.expectEqual(@as(u8, 0x7f), try input.takeByte());
}

test "srs value readers preserve boundaries and release failed allocations" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, readValues, .{});
}
