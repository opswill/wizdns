// Encodes complete byte keys for DNS packet caches.

const std = @import("std");

pub const SourceAddress = union(enum) {
    none,
    ip4: [4]u8,
    ip6: [16]u8,
};

pub const PacketInput = struct {
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    listener: []const u8,
    source: SourceAddress,
    variant: []const u8,
};

pub const ResponseInput = struct {
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    listener: []const u8,
    upstream: []const u8,
    matched_rule_id: u32,
    variant: []const u8,
};

pub fn encodePacket(input: PacketInput, out: []u8) ![]const u8 {
    var key = try startKey(input, out, 0);
    switch (input.source) {
        .none => try append(&key, &.{0}),
        .ip4 => |bytes| try append(&key, &([_]u8{4} ++ bytes)),
        .ip6 => |bytes| try append(&key, &([_]u8{6} ++ bytes)),
    }
    try writeString(&key, input.variant);
    return key.items;
}

pub fn encodeResponse(input: ResponseInput, out: []u8) ![]const u8 {
    var key = try startKey(input, out, 1);
    try writeString(&key, input.upstream);
    try writeInt(&key, u32, input.matched_rule_id);
    try writeString(&key, input.variant);
    return key.items;
}

fn startKey(input: anytype, out: []u8, comptime kind: u8) !std.ArrayList(u8) {
    var key = std.ArrayList(u8).initBuffer(out);
    try append(&key, &.{ 1, kind });
    try writeString(&key, input.qname);
    const question = key.addManyAsArrayBounded(4) catch return error.WriteFailed;
    std.mem.writeInt(u16, question[0..2], input.qtype, .big);
    std.mem.writeInt(u16, question[2..4], input.qclass, .big);
    try writeString(&key, input.listener);
    return key;
}

fn append(key: *std.ArrayList(u8), value: []const u8) !void {
    key.appendSliceBounded(value) catch return error.WriteFailed;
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
