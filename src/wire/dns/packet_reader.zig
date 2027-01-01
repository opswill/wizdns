// DNS packet parsing.

const std = @import("std");
const framing = @import("framing.zig");
const types = @import("packet_types.zig");
const wire_scan = @import("wire_scan.zig");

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

pub fn parseResourceRecord(
    packet: []const u8,
    pos: *usize,
    allocator: std.mem.Allocator,
) !types.DnsResourceRecord {
    var buf: [@import("name.zig").MAX_PRESENTATION_BYTES]u8 = undefined;
    var record = try parseResourceRecordInto(packet, pos, &buf);
    record.name = try allocator.dupe(u8, record.name);
    return record;
}

/// The returned owner name borrows name_buf and RDATA borrows the packet.
pub fn parseResourceRecordInto(packet: []const u8, pos: *usize, name_buf: []u8) !types.DnsResourceRecord {
    const start = pos.*;
    const name = try wire_scan.reconstructNameInto(packet, pos, name_buf);
    const rr = try wire_scan.scanRecordAfterName(packet, start, pos);
    const rdata = packet[rr.rdata_start..rr.rdata_end];
    return .{
        .name = name_buf[0..name.len],
        .rtype = rr.rtype,
        .class = rr.class,
        .ttl = rr.ttl,
        .rdlength = @intCast(rdata.len),
        .rdata = rdata,
    };
}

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

    // RFC 5952 forbids compressing a single zero group.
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

/// Only the first question is returned.
pub fn parseQuery(packet: []const u8, allocator: std.mem.Allocator) !types.DnsQueryInfo {
    var name_buf: [@import("name.zig").MAX_PRESENTATION_BYTES]u8 = undefined;
    const parsed = try parseQueryIntoBuffer(packet, name_buf[0..]);
    const name = try allocator.dupe(u8, parsed.name);
    return .{ .name = name, .qtype = parsed.qtype, .class = parsed.class };
}

pub fn reconstructName(packet: []const u8, pos: *usize, allocator: std.mem.Allocator) ![]u8 {
    var name_buf: [@import("name.zig").MAX_PRESENTATION_BYTES]u8 = undefined;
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
    var wire_len: u8 = undefined;
    return readQuestion(packet, &pos, name_buf, &wire_len);
}

fn readQuestion(packet: []const u8, pos: *usize, name_buf: []u8, wire_len: *u8) !types.DnsQueryInfoView {
    const name = try wire_scan.readQuestionName(packet, pos, name_buf, wire_len);
    if (pos.* + 4 > packet.len) return error.PacketTooShort;
    const tail = packet[pos.*..][0..4];
    pos.* += 4;
    return .{
        .name = name,
        .qtype = std.mem.readInt(u16, tail[0..2], .big),
        .class = std.mem.readInt(u16, tail[2..4], .big),
    };
}

pub const ParsedRequestView = struct {
    /// Zero for compressed questions, which cannot be used as borrowed cache keys.
    wire_name_len: u8,
    opt: @import("edns/parser.zig").Summary,
    header: types.DnsHeader,
    name: []const u8,
    qtype: u16,
    class: u16,
};

/// Parse the single standard QUERY accepted by the proxy and verify that the
/// complete packet is structurally accounted for.
pub fn parseRequestWithHeaderIntoBuffer(packet: []const u8, name_buf: []u8) !ParsedRequestView {
    const header = try parseHeader(packet);
    if (header.qr != 0) return error.NotQuery;
    if (header.opcode != 0) return error.UnsupportedOpcode;
    if (header.z != 0 or header.rcode != 0) return error.InvalidQueryFlags;
    return readRequestSections(packet, header, name_buf);
}

/// Variant encoding includes all flag bits, independently of ingress acceptance.
pub fn readRequestSections(packet: []const u8, header: types.DnsHeader, name_buf: []u8) !ParsedRequestView {
    if (header.qdcount != 1) return error.UnsupportedQuestionCount;
    if (header.ancount != 0 or header.nscount != 0) return error.UnsupportedQuerySection;

    var pos: usize = framing.HEADER_BYTES;
    var wire_name_len: u8 = undefined;
    const question = try readQuestion(packet, &pos, name_buf, &wire_name_len);
    var opt: @import("edns/parser.zig").Summary = .{};
    for (0..header.arcount) |_| {
        const rr = try wire_scan.scanResourceRecord(packet, &pos);
        if (rr.rtype == 41) try opt.observe(packet, rr);
    }
    if (pos != packet.len) return error.TrailingQueryData;

    return .{
        .header = header,
        .opt = opt,
        .name = question.name,
        .wire_name_len = wire_name_len,
        .qtype = question.qtype,
        .class = question.class,
    };
}

/// Parse the single standard QUERY accepted by the proxy and verify that the
/// complete packet is structurally accounted for.
pub fn parseRequestIntoBuffer(packet: []const u8, name_buf: []u8) !types.DnsQueryInfoView {
    const parsed = try parseRequestWithHeaderIntoBuffer(packet, name_buf);
    return .{
        .name = parsed.name,
        .qtype = parsed.qtype,
        .class = parsed.class,
    };
}
