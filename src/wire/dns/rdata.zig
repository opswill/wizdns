// src/wire/dns/rdata.zig - DNS RDATA 解析与格式化辅助

const std = @import("std");
const packet_parser = @import("packet_reader.zig");
const packet_types = @import("packet_types.zig");

/// 从响应包子切片计算 RDATA 在线格式包内的偏移。
pub fn rdataOffsetInPacket(rdata: []const u8, packet: []const u8) !usize {
    const packet_start = @intFromPtr(packet.ptr);
    const packet_end = std.math.add(usize, packet_start, packet.len) catch return error.InvalidPointer;
    const rdata_start = @intFromPtr(rdata.ptr);
    const rdata_end = std.math.add(usize, rdata_start, rdata.len) catch return error.InvalidPointer;

    if (rdata_start < packet_start or rdata_start > packet_end) return error.InvalidPointer;
    if (rdata_end > packet_end) return error.InvalidPointer;

    return rdata_start - packet_start;
}

/// 从 CNAME/NS/PTR/MX RDATA 中提取域名，支持 DNS 压缩指针。
pub fn extractDomainFromRdata(
    rr: *const packet_types.DnsResourceRecord,
    packet: []const u8,
    allocator: std.mem.Allocator,
) !?[]u8 {
    if (rr.rtype == 5 or rr.rtype == 2 or rr.rtype == 12) {
        var pos = try rdataOffsetInPacket(rr.rdata, packet);
        return try extractExactDomain(packet, &pos, pos + rr.rdata.len, allocator);
    }

    if (rr.rtype == 15 and rr.rdata.len > 2) {
        const rdata_offset = try rdataOffsetInPacket(rr.rdata, packet);
        var pos = rdata_offset + 2;
        return try extractExactDomain(packet, &pos, rdata_offset + rr.rdata.len, allocator);
    }

    return null;
}

fn extractExactDomain(packet: []const u8, pos: *usize, end: usize, allocator: std.mem.Allocator) ![]u8 {
    const domain = try packet_parser.reconstructName(packet, pos, allocator);
    errdefer allocator.free(domain);
    if (pos.* != end) return error.InvalidRdataLength;
    return domain;
}

/// 从 TXT RDATA 中提取拼接后的 character-string 文本。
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
