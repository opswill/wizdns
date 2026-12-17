// Verifies allocation-free EDNS option walking.

const std = @import("std");
const wizdns = @import("wizdns");

test "wire.edns: option iterator preserves repeated and unknown options" {
    const rdata = [_]u8{
        0,    10,   0, 2, 1, 2,
        0xfd, 0xe8, 0, 1, 3, 0,
        10,   0,    0,
    };
    var it = wizdns.wire.dns.edns.parser.OptionIterator.init(&rdata);
    const first = (try it.next()).?;
    try std.testing.expectEqual(@as(u16, 10), first.code.toU16());
    try std.testing.expectEqualSlices(u8, &.{ 1, 2 }, first.data);
    const second = (try it.next()).?;
    try std.testing.expectEqual(@as(u16, 65000), second.code.toU16());
    try std.testing.expectEqualSlices(u8, &.{3}, second.data);
    const third = (try it.next()).?;
    try std.testing.expectEqual(@as(u16, 10), third.code.toU16());
    try std.testing.expectEqual(@as(usize, 0), third.data.len);
    try std.testing.expect((try it.next()) == null);
}

test "wire.edns: option iterator rejects truncated data" {
    var it = wizdns.wire.dns.edns.parser.OptionIterator.init(&.{ 0, 1, 0, 2, 1 });
    try std.testing.expectError(error.PacketTooShort, it.next());
}
