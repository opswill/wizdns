// Ingress doq request flow tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const doq_request_flow = ti.ingress.doq.request_flow;

test "ingress.doq.request_flow: buffered message length rejects empty and trailing data" {
    try std.testing.expect(try doq_request_flow.bufferedMessageLength(&[_]u8{0x00}) == null);
    try std.testing.expectError(error.EmptyMessage, doq_request_flow.bufferedMessageLength(&[_]u8{ 0x00, 0x00 }));
    try std.testing.expectError(error.TrailingData, doq_request_flow.bufferedMessageLength(&[_]u8{ 0x00, 0x01, 0xaa, 0xbb }));
    try std.testing.expectEqual(@as(?usize, 1), try doq_request_flow.bufferedMessageLength(&[_]u8{ 0x00, 0x01, 0xaa }));
}

test "ingress.doq.request_flow: query is complete only when FIN matches the framed message" {
    const complete = [_]u8{ 0x00, 0x01, 0xaa };
    try std.testing.expect(try doq_request_flow.finishedMessageLength(&complete, false) == null);
    try std.testing.expectEqual(@as(?usize, 1), try doq_request_flow.finishedMessageLength(&complete, true));
    try std.testing.expectError(error.TruncatedMessage, doq_request_flow.finishedMessageLength(&[_]u8{ 0x00, 0x02, 0xaa }, true));
    try std.testing.expectError(error.TrailingData, doq_request_flow.finishedMessageLength(&[_]u8{ 0x00, 0x01, 0xaa, 0xbb }, true));
    try std.testing.expectEqual(@as(usize, 65537), @import("wizdns").wire.dns.framing.MAX_FRAMED_MESSAGE_BYTES);
}
