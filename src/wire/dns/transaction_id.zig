// wire/dns/transaction_id.zig - DNS transaction ID accessors.

const std = @import("std");

pub fn read(packet: []const u8) !u16 {
    if (packet.len < 2) return error.PacketTooShort;
    return std.mem.readInt(u16, packet[0..2], .big);
}

pub fn write(packet: []u8, id: u16) !void {
    if (packet.len < 2) return error.PacketTooShort;
    std.mem.writeInt(u16, packet[0..2], id, .big);
}

pub fn writeAssumeCapacity(packet: []u8, id: u16) void {
    std.debug.assert(packet.len >= 2);
    std.mem.writeInt(u16, packet[0..2], id, .big);
}
