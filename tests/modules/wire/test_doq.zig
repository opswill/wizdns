// DNS-over-QUIC wire constant tests.

const std = @import("std");
const doq = @import("wizdns").wire.doq;

test "wire.doq: application error codes match RFC 9250" {
    try std.testing.expectEqual(@as(u64, 0x2), doq.PROTOCOL_ERROR);
    try std.testing.expectEqual(@as(u64, 0x3), doq.REQUEST_CANCELLED);
}
