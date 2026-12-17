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
    var writer = std.Io.Writer.fixed(out);
    try writer.writeByte(1);
    try writer.writeByte(0);
    try writeString(&writer, input.qname);
    try writer.writeInt(u16, input.qtype, .big);
    try writer.writeInt(u16, input.qclass, .big);
    try writeString(&writer, input.listener);
    switch (input.source) {
        .none => try writer.writeByte(0),
        .ip4 => |bytes| {
            try writer.writeByte(4);
            try writer.writeAll(&bytes);
        },
        .ip6 => |bytes| {
            try writer.writeByte(6);
            try writer.writeAll(&bytes);
        },
    }
    try writeString(&writer, input.variant);
    return writer.buffered();
}

pub fn encodeResponse(input: ResponseInput, out: []u8) ![]const u8 {
    var writer = std.Io.Writer.fixed(out);
    try writer.writeByte(1);
    try writer.writeByte(1);
    try writeString(&writer, input.qname);
    try writer.writeInt(u16, input.qtype, .big);
    try writer.writeInt(u16, input.qclass, .big);
    try writeString(&writer, input.listener);
    try writeString(&writer, input.upstream);
    try writer.writeInt(u32, input.matched_rule_id, .big);
    try writeString(&writer, input.variant);
    return writer.buffered();
}

fn writeString(writer: *std.Io.Writer, value: []const u8) !void {
    try writer.writeInt(u32, @intCast(value.len), .big);
    try writer.writeAll(value);
}
