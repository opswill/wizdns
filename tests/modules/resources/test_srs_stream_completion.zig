// SRS parsing requires complete rules and a completed compressed stream.
const std = @import("std");
const parse = @import("wizdns").internals.resources.format.sing_box.parse;

const complete = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9c, 0x63, 0x64, 0xf8, 0xcf, 0x00, 0x00, 0x02, 0x06, 0x01, 0x01 };

test "srs rejects decoded bytes after the declared rules" {
    const extra = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9c, 0x63, 0x64, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x03, 0x07, 0x01, 0x01 };
    var result = parse(std.testing.allocator, &extra) catch |err| {
        try std.testing.expectEqual(error.InvalidFormat, err);
        return;
    };
    result.deinit();
    return error.ExpectedInvalidFormat;
}

test "srs accepts complete streams and rejects every truncation" {
    var valid = try parse(std.testing.allocator, &complete);
    valid.deinit();
    for (0..complete.len) |end| {
        var result = parse(std.testing.allocator, complete[0..end]) catch continue;
        result.deinit();
        return error.ExpectedTruncationError;
    }
}

test "srs rejects a corrupted zlib checksum" {
    var corrupted = complete;
    corrupted[corrupted.len - 1] ^= 1;
    var result = parse(std.testing.allocator, &corrupted) catch |err| {
        try std.testing.expectEqual(error.InvalidFormat, err);
        return;
    };
    result.deinit();
    return error.ExpectedChecksumError;
}

test "srs checksum covers values larger than the decompression window" {
    // One domain-keyword rule containing 40000 'a' bytes.
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9c, 0xed, 0xc1, 0x31, 0x01, 0x00, 0x20, 0x08, 0x00, 0x30, 0xc0, 0xa4, 0xb6, 0xf4, 0xa4, 0x19, 0x7c, 0xa6, 0xd8, 0x96, 0x71, 0xb2, 0x5f, 0x5d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x9b, 0x58, 0x9d, 0x82, 0x3a, 0x34 };
    var valid = try parse(std.testing.allocator, &content);
    defer valid.deinit();
    try std.testing.expectEqualStrings(&@as([40000]u8, @splat('a')), valid.sing_box.keyword_entries[0]);
    var corrupted = content;
    corrupted[corrupted.len - 4] ^= 1;
    try std.testing.expectError(error.InvalidFormat, parse(std.testing.allocator, &corrupted));
}
