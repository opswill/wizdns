// DNS response name encoding validates whole-name capacity and syntax before writing.
const std = @import("std");
const records = @import("wizdns").internals.wire.dns_response_records;

test "response names encode roots and preserve label bytes within exact capacity" {
    const cases = [_]struct { name: []const u8, wire: []const u8 }{
        .{ .name = "", .wire = "\x00" },
        .{ .name = ".", .wire = "\x00" },
        .{ .name = "Ab.example.", .wire = "\x02Ab\x07example\x00" },
        .{ .name = "a.b", .wire = "\x01a\x01b\x00" },
    };
    for (cases) |case| {
        var buffer = @as([32]u8, @splat(0xaa));
        const end = try records.encodeDomainName(buffer[0 .. 2 + case.wire.len], 2, case.name);
        try std.testing.expectEqual(2 + case.wire.len, end);
        try std.testing.expectEqualSlices(u8, case.wire, buffer[2..end]);
        try std.testing.expectEqual(@as(u8, 0xaa), buffer[1]);
        try std.testing.expectEqual(@as(u8, 0xaa), buffer[end]);
    }
}

test "response names reject insufficient capacity and invalid labels without partial writes" {
    var buffer = @as([16]u8, @splat(0xaa));
    const original = buffer;
    for ([_]usize{ 0, 1, 3, 4 }) |len| {
        try std.testing.expectError(error.BufferOverflow, records.encodeDomainName(buffer[0..len], 0, "a.b"));
        try std.testing.expectEqualSlices(u8, &original, &buffer);
    }
    try std.testing.expectError(error.BufferOverflow, records.encodeDomainName(&buffer, 17, "."));
    for ([_][]const u8{ ".example", "a..b", "a.." }) |name| {
        try std.testing.expectError(error.InvalidDomainName, records.encodeDomainName(&buffer, 0, name));
    }
    try std.testing.expectError(error.LabelTooLong, records.encodeDomainName(&buffer, 0, &@as([64]u8, @splat('a'))));
    try std.testing.expectEqualSlices(u8, &original, &buffer);
}

test "response names enforce the 255 byte wire limit" {
    const name = &@as([63]u8, @splat('a')) ++ "." ++ &@as([63]u8, @splat('b')) ++ "." ++ &@as([63]u8, @splat('c')) ++ "." ++ &@as([61]u8, @splat('d'));
    var buffer = @as([257]u8, @splat(0xaa));
    const end = try records.encodeDomainName(buffer[0..256], 1, name);
    try std.testing.expectEqual(@as(usize, 256), end);
    try std.testing.expectEqual(@as(u8, 63), buffer[1]);
    try std.testing.expectEqual(@as(u8, 61), buffer[193]);
    try std.testing.expectEqual(@as(u8, 0), buffer[255]);
    try std.testing.expectEqual(@as(u8, 0xaa), buffer[256]);
    const original = buffer;
    try std.testing.expectError(error.BufferOverflow, records.encodeDomainName(buffer[0..255], 1, name));
    try std.testing.expectError(error.NameTooLong, records.encodeDomainName(&buffer, 0, name ++ "d"));
    try std.testing.expectEqualSlices(u8, &original, &buffer);
}
