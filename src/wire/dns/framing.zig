// DNS stream 2-byte length-prefix framing.

const std = @import("std");

pub const HEADER_BYTES: usize = 12;
pub const QUESTION_NAME_POINTER: u16 = 0xc000 | @as(u16, HEADER_BYTES);
pub const LENGTH_PREFIX_BYTES: usize = 2;
pub const MAX_PAYLOAD_BYTES: usize = std.math.maxInt(u16);
pub const MAX_FRAMED_MESSAGE_BYTES: usize = LENGTH_PREFIX_BYTES + MAX_PAYLOAD_BYTES;

pub fn writeLengthPrefix(out: []u8, payload_len: usize) !void {
    if (out.len < LENGTH_PREFIX_BYTES) return error.BufferTooSmall;
    const len = std.math.cast(u16, payload_len) orelse return error.PayloadTooLarge;
    std.mem.writeInt(u16, out[0..LENGTH_PREFIX_BYTES], len, .big);
}

pub fn readLengthPrefix(prefix: []const u8) !u16 {
    if (prefix.len < LENGTH_PREFIX_BYTES) return error.BufferTooSmall;
    return std.mem.readInt(u16, prefix[0..LENGTH_PREFIX_BYTES], .big);
}

pub fn allocFrame(allocator: std.mem.Allocator, payload: []const u8) ![]u8 {
    if (payload.len > MAX_PAYLOAD_BYTES) return error.PayloadTooLarge;

    const frame = try allocator.alloc(u8, payload.len + LENGTH_PREFIX_BYTES);
    writeLengthPrefix(frame[0..LENGTH_PREFIX_BYTES], payload.len) catch unreachable;
    @memcpy(frame[LENGTH_PREFIX_BYTES..], payload);
    return frame;
}
