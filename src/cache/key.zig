// Encodes complete byte keys for the DNS cache.

const std = @import("std");

pub const Input = struct {
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    listener: []const u8,
    upstream: []const u8,
    matched_rule_id: u32,
    variant: []const u8,
};

pub fn encode(input: Input, out: []u8) ![]const u8 {
    var key = std.ArrayList(u8).initBuffer(out);
    try writeString(&key, input.qname);
    const question = key.addManyAsArrayBounded(4) catch return error.WriteFailed;
    std.mem.writeInt(u16, question[0..2], input.qtype, .big);
    std.mem.writeInt(u16, question[2..4], input.qclass, .big);
    try writeString(&key, input.listener);
    try writeString(&key, input.upstream);
    try writeInt(&key, u32, input.matched_rule_id);
    try writeString(&key, input.variant);
    return key.items;
}

fn writeInt(key: *std.ArrayList(u8), comptime T: type, value: T) !void {
    const bytes = key.addManyAsArrayBounded(@sizeOf(T)) catch return error.WriteFailed;
    std.mem.writeInt(T, bytes, value, .big);
}

fn writeString(key: *std.ArrayList(u8), value: []const u8) !void {
    const len = std.math.cast(u32, value.len) orelse return error.WriteFailed;
    const size = std.math.add(usize, 4, value.len) catch return error.WriteFailed;
    const field = key.addManyAsSliceBounded(size) catch return error.WriteFailed;
    std.mem.writeInt(u32, field[0..4], len, .big);
    @memcpy(field[4..], value);
}
