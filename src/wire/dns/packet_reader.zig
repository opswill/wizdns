// src/wire/dns/packet_reader.zig - DNS 报文头、问题区与资源记录解析

const std = @import("std");
const framing = @import("framing.zig");
const types = @import("packet_types.zig");
const wire_scan = @import("wire_scan.zig");

/// 解析 DNS Header。
pub fn parseHeader(packet: []const u8) !types.DnsHeader {
    if (packet.len < framing.HEADER_BYTES) {
        return error.PacketTooShort;
    }

    const id = std.mem.readInt(u16, packet[0..2], .big);
    const flags = std.mem.readInt(u16, packet[2..4], .big);

    return types.DnsHeader{
        .id = id,
        .qr = @intCast((flags >> 15) & 0x1),
        .opcode = @intCast((flags >> 11) & 0xF),
        .aa = @intCast((flags >> 10) & 0x1),
        .tc = @intCast((flags >> 9) & 0x1),
        .rd = @intCast((flags >> 8) & 0x1),
        .ra = @intCast((flags >> 7) & 0x1),
        .z = @intCast((flags >> 6) & 0x1),
        .ad = @intCast((flags >> 5) & 0x1),
        .cd = @intCast((flags >> 4) & 0x1),
        .rcode = @intCast(flags & 0xF),
        .qdcount = std.mem.readInt(u16, packet[4..6], .big),
        .ancount = std.mem.readInt(u16, packet[6..8], .big),
        .nscount = std.mem.readInt(u16, packet[8..10], .big),
        .arcount = std.mem.readInt(u16, packet[10..12], .big),
    };
}

/// 解析 DNS 资源记录（Answer/Authority/Additional Section）
pub fn parseResourceRecord(
    packet: []const u8,
    pos: *usize,
    allocator: std.mem.Allocator,
) !types.DnsResourceRecord {
    // 解析域名
    const name = try reconstructName(packet, pos, allocator);
    errdefer allocator.free(name);

    // 读取 TYPE, CLASS, TTL, RDLENGTH
    if (pos.* + 10 > packet.len) {
        return error.PacketTooShort;
    }

    const rtype = std.mem.readInt(u16, packet[pos.*..][0..2], .big);
    const class = std.mem.readInt(u16, packet[pos.* + 2 ..][0..2], .big);
    const ttl = std.mem.readInt(u32, packet[pos.* + 4 ..][0..4], .big);
    const rdlength = std.mem.readInt(u16, packet[pos.* + 8 ..][0..2], .big);
    pos.* += 10;

    // 读取 RDATA
    if (pos.* + rdlength > packet.len) {
        return error.PacketTooShort;
    }

    const rdata = packet[pos.* .. pos.* + rdlength];
    pos.* += rdlength;

    return types.DnsResourceRecord{
        .name = name,
        .rtype = rtype,
        .class = class,
        .ttl = ttl,
        .rdlength = rdlength,
        .rdata = rdata,
    };
}

/// 从 A 或 AAAA 记录的 RDATA 中提取 IP 地址字符串
pub fn extractIpFromRdata(rtype: u16, rdata: []const u8, allocator: std.mem.Allocator) !?[]u8 {
    if (rtype == 1) { // A record (IPv4)
        if (rdata.len != 4) return null;
        return try allocator.print("{d}.{d}.{d}.{d}", .{ rdata[0], rdata[1], rdata[2], rdata[3] });
    } else if (rtype == 28) { // AAAA record (IPv6)
        if (rdata.len != 16) return null;
        var buf: [39]u8 = undefined;
        const formatted = try formatIpv6Rdata(buf[0..], rdata[0..16].*);
        return try allocator.dupe(u8, formatted);
    }
    return null;
}

fn formatIpv6Rdata(buf: []u8, bytes: [16]u8) ![]const u8 {
    var words: [8]u16 = undefined;
    for (0..8) |i| {
        words[i] = (@as(u16, bytes[i * 2]) << 8) | bytes[i * 2 + 1];
    }

    var best_start: usize = 0;
    var best_len: usize = 0;
    var cur_start: usize = 0;
    var cur_len: usize = 0;

    for (words, 0..) |word, i| {
        if (word == 0) {
            if (cur_len == 0) cur_start = i;
            cur_len += 1;
        } else {
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
            cur_len = 0;
        }
    }
    if (cur_len > best_len) {
        best_start = cur_start;
        best_len = cur_len;
    }

    // RFC 5952 规定仅压缩长度 >= 2 的最长零段，避免产生 2001:db8:0:1:: 这类过度压缩差异。
    if (best_len < 2) best_len = 0;

    var fbs = std.Io.Writer.fixed(buf);
    var emitted = false;
    var just_compressed = false;
    var i: usize = 0;
    while (i < words.len) {
        if (best_len > 0 and i == best_start) {
            try fbs.writeAll("::");
            emitted = true;
            just_compressed = true;
            i += best_len;
            continue;
        }

        if (emitted and !just_compressed) {
            try fbs.writeByte(':');
        }

        try fbs.print("{x}", .{words[i]});
        emitted = true;
        just_compressed = false;
        i += 1;
    }

    if (!emitted) {
        try fbs.writeAll("::");
    }

    return fbs.buffered();
}

/// 解析 DNS 查询报文中的 Question 部分
/// - 支持压缩指针
/// - 只解析第一个 Question（QDCOUNT > 0 时）
/// - 返回解析后的域名、QTYPE、QCLASS
pub fn parseQuery(packet: []const u8, allocator: std.mem.Allocator) !types.DnsQueryInfo {
    var name_buf: [255]u8 = undefined;
    const parsed = try parseQueryIntoBuffer(packet, name_buf[0..]);
    const name = try allocator.dupe(u8, parsed.name);
    errdefer allocator.free(name);
    return .{ .name = name, .qtype = parsed.qtype, .class = parsed.class };
}

/// 重建域名（支持压缩指针），并将 pos 推进到 Question 末尾
pub fn reconstructName(packet: []const u8, pos: *usize, allocator: std.mem.Allocator) ![]u8 {
    var name_buf: [255]u8 = undefined;
    const name = try wire_scan.reconstructNameInto(packet, pos, name_buf[0..]);
    return allocator.dupe(u8, name);
}

pub fn parseQueryIntoBuffer(packet: []const u8, name_buf: []u8) !types.DnsQueryInfoView {
    if (packet.len < framing.HEADER_BYTES) {
        return error.PacketTooShort;
    }

    const qdcount = std.mem.readInt(u16, packet[4..6], .big);
    if (qdcount == 0) {
        return error.NoQuestion;
    }

    var pos: usize = framing.HEADER_BYTES;
    const name = try wire_scan.reconstructNameInto(packet, &pos, name_buf);

    if (pos + 4 > packet.len) {
        return error.PacketTooShort;
    }

    const qtype = std.mem.readInt(u16, packet[pos..][0..2], .big);
    const qclass = std.mem.readInt(u16, packet[pos + 2 ..][0..2], .big);

    return .{ .name = name, .qtype = qtype, .class = qclass };
}

/// Parse the single standard QUERY accepted by the proxy and verify that the
/// complete packet is structurally accounted for.
pub fn parseRequestIntoBuffer(packet: []const u8, name_buf: []u8) !types.DnsQueryInfoView {
    const header = try parseHeader(packet);
    if (header.qr != 0) return error.NotQuery;
    if (header.opcode != 0) return error.UnsupportedOpcode;
    if (header.z != 0 or header.rcode != 0) return error.InvalidQueryFlags;
    if (header.qdcount != 1) return error.UnsupportedQuestionCount;
    if (header.ancount != 0 or header.nscount != 0) return error.UnsupportedQuerySection;

    var pos: usize = framing.HEADER_BYTES;
    const name = try wire_scan.reconstructNameInto(packet, &pos, name_buf);
    if (pos + 4 > packet.len) return error.PacketTooShort;
    const qtype = std.mem.readInt(u16, packet[pos..][0..2], .big);
    const qclass = std.mem.readInt(u16, packet[pos + 2 ..][0..2], .big);
    pos += 4;

    for (0..header.arcount) |_| try wire_scan.skipResourceRecord(packet, &pos);
    if (pos != packet.len) return error.TrailingQueryData;

    return .{ .name = name, .qtype = qtype, .class = qclass };
}
