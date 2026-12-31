// DNS record data decoding.

const std = @import("std");
const wire_scan = @import("wire_scan.zig");
const packet_types = @import("packet_types.zig");

pub fn rdataOffsetInPacket(rdata: []const u8, packet: []const u8) !usize {
    const packet_start = @intFromPtr(packet.ptr);
    const packet_end = std.math.add(usize, packet_start, packet.len) catch return error.InvalidPointer;
    const rdata_start = @intFromPtr(rdata.ptr);
    const rdata_end = std.math.add(usize, rdata_start, rdata.len) catch return error.InvalidPointer;

    if (rdata_start < packet_start or rdata_start > packet_end) return error.InvalidPointer;
    if (rdata_end > packet_end) return error.InvalidPointer;

    return rdata_start - packet_start;
}

pub fn extractDomainFromRdata(
    rr: *const packet_types.DnsResourceRecord,
    packet: []const u8,
    allocator: std.mem.Allocator,
) !?[]u8 {
    var buf: [@import("name.zig").MAX_PRESENTATION_BYTES]u8 = undefined;
    const value = try extractDomainInto(rr, packet, &buf) orelse return null;
    return try allocator.dupe(u8, value);
}

pub fn extractDomainInto(rr: *const packet_types.DnsResourceRecord, packet: []const u8, buf: []u8) !?[]const u8 {
    const skip: usize = switch (rr.rtype) {
        5, 2, 12 => 0,
        15 => if (rr.rdata.len > 2) 2 else return null,
        else => return null,
    };
    const offset = try rdataOffsetInPacket(rr.rdata, packet);
    var pos = offset + skip;
    const domain = try wire_scan.reconstructNameInto(packet, &pos, buf);
    if (pos != offset + rr.rdata.len) return error.InvalidRdataLength;
    return domain;
}

pub fn extractTextFromRdata(
    rr: *const packet_types.DnsResourceRecord,
    allocator: std.mem.Allocator,
) !?[]u8 {
    if (rr.rtype != 16) return null;
    if (rr.rdata.len == 0) return null;

    var result = try std.ArrayList(u8).initCapacity(allocator, rr.rdata.len);
    errdefer result.deinit(allocator);

    var pos: usize = 0;
    while (pos < rr.rdata.len) {
        const len = rr.rdata[pos];
        pos += 1;
        if (pos + len > rr.rdata.len) return error.PacketTooShort;

        try result.appendSlice(allocator, rr.rdata[pos .. pos + len]);
        pos += len;
    }

    return try result.toOwnedSlice(allocator);
}
