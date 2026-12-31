// wire/dns/wire_scan.zig - DNS wire-format section scanning and name skipping helpers.

const std = @import("std");
const dns_name = @import("name.zig");
const framing = @import("framing.zig");

const MAX_COMPRESSION_JUMPS: usize = 128;

/// Validates and skips a wire-format DNS name without copying label bytes, advancing `pos`.
pub fn skipName(dns_packet: []const u8, pos: *usize) !void {
    var wire_len: usize = 0;
    var current = pos.*;
    var jumped = false;
    var jumps: usize = 0;

    while (true) {
        if (current >= dns_packet.len) return error.PacketTooShort;
        const len = dns_packet[current];

        if (len == 0) {
            wire_len += 1;
            if (wire_len > dns_name.MAX_WIRE_BYTES) return error.NameTooLong;
            current += 1;
            break;
        }
        if ((len & 0xc0) == 0xc0) {
            if (jumps >= MAX_COMPRESSION_JUMPS) return error.InfiniteLoop;
            if (current + 1 >= dns_packet.len) return error.PacketTooShort;
            const offset = (@as(usize, len & 0x3f) << 8) | dns_packet[current + 1];
            if (offset < framing.HEADER_BYTES or offset >= current) return error.InvalidPointer;
            if (!jumped) {
                pos.* = current + 2;
                jumped = true;
            }
            current = offset;
            jumps += 1;
            continue;
        }
        if ((len & 0xc0) != 0) return error.InvalidLabelType;

        wire_len += 1 + @as(usize, len);
        if (wire_len >= dns_name.MAX_WIRE_BYTES) return error.NameTooLong;
        current += 1;
        if (current + len > dns_packet.len) return error.PacketTooShort;
        current += len;
    }

    if (!jumped) pos.* = current;
}

/// Decompresses and validates a DNS name, advancing `pos` past the wire-format name.
pub fn reconstructNameInto(dns_packet: []const u8, pos: *usize, out: []u8) ![]const u8 {
    return reconstructName(dns_packet, pos, out, .text);
}

/// Decompresses a name while preserving label boundaries and folding ASCII case.
pub fn canonicalNameInto(dns_packet: []const u8, pos: *usize, out: []u8) ![]const u8 {
    return reconstructName(dns_packet, pos, out, .canonical);
}

pub fn uncompressedNameInto(dns_packet: []const u8, pos: *usize, out: []u8) ![]const u8 {
    return reconstructName(dns_packet, pos, out, .wire);
}

const NameFormat = enum { text, wire, canonical };

fn reconstructName(dns_packet: []const u8, pos: *usize, out: []u8, comptime format: NameFormat) ![]const u8 {
    const wire = format != .text;
    var out_len: usize = 0;
    var wire_len: usize = 1;
    var current = pos.*;
    var jumped = false;
    var jumps: usize = 0;

    while (true) {
        if (current >= dns_packet.len) return error.PacketTooShort;
        const len = dns_packet[current];

        if (len == 0) {
            current += 1;
            break;
        }
        if ((len & 0xc0) == 0xc0) {
            if (jumps >= MAX_COMPRESSION_JUMPS) return error.InfiniteLoop;
            if (current + 1 >= dns_packet.len) return error.PacketTooShort;
            const offset = (@as(usize, len & 0x3f) << 8) | dns_packet[current + 1];
            // Compression refers to an earlier name, never the header or later data.
            if (offset < framing.HEADER_BYTES or offset >= current) return error.InvalidPointer;
            if (!jumped) {
                pos.* = current + 2;
                jumped = true;
            }
            current = offset;
            jumps += 1;
            continue;
        }
        if ((len & 0xc0) != 0) return error.InvalidLabelType;

        const separator_len: usize = if (wire) 1 else @intFromBool(out_len != 0);
        wire_len += 1 + len;
        if (wire_len > dns_name.MAX_WIRE_BYTES or out_len + separator_len + len > out.len) return error.NameTooLong;
        if (separator_len != 0) {
            out[out_len] = if (wire) len else '.';
            out_len += 1;
        }

        current += 1;
        if (current + len > dns_packet.len) return error.PacketTooShort;
        const label = dns_packet[current .. current + len];
        if (!wire) {
            for (label) |ch| {
                if (ch == '.' or ch == '\\') {
                    if (out.len - out_len < 4) return error.NameTooLong;
                    out[out_len..][0..4].* = if (ch == '.') "\\046".* else "\\092".*;
                    out_len += 4;
                } else {
                    if (out_len == out.len) return error.NameTooLong;
                    out[out_len] = ch;
                    out_len += 1;
                }
            }
            current += len;
            continue;
        }
        @memcpy(out[out_len .. out_len + len], label);
        if (format == .canonical) for (out[out_len .. out_len + len]) |*ch| {
            ch.* = std.ascii.toLower(ch.*);
        };
        out_len += len;
        current += len;
    }

    if (!jumped) pos.* = current;
    if (wire) {
        if (out_len >= out.len) return error.NameTooLong;
        out[out_len] = 0;
        return out[0 .. out_len + 1];
    }
    if (out_len != 0) return out[0..out_len];
    if (out.len == 0) return error.NameTooLong;
    out[0] = '.';
    return out[0..1];
}

pub const QuestionInfo = struct {
    start: usize,
    end: usize,
    qtype: u16,
    qclass: u16,
};

pub const ResourceRecordInfo = struct {
    start: usize,
    end: usize,
    rtype: u16,
    class: u16,
    ttl: u32,
    ttl_offset: usize,
    rdata_start: usize,
    rdata_end: usize,
};

/// Scans and skips a Question entry, returning its wire span and QTYPE/QCLASS.
pub fn scanQuestion(dns_packet: []const u8, pos: *usize) !QuestionInfo {
    const start = pos.*;
    try skipName(dns_packet, pos);

    if (pos.* + 4 > dns_packet.len) return error.PacketTooShort;
    const qtype = std.mem.readInt(u16, dns_packet[pos.*..][0..2], .big);
    const qclass = std.mem.readInt(u16, dns_packet[pos.* + 2 ..][0..2], .big);
    pos.* += 4;

    return .{
        .start = start,
        .end = pos.*,
        .qtype = qtype,
        .qclass = qclass,
    };
}

/// Returns the byte offset immediately after the Question Section.
pub fn questionSectionEnd(dns_packet: []const u8, qdcount: u16) !usize {
    var pos: usize = framing.HEADER_BYTES;
    for (0..qdcount) |_| {
        _ = try scanQuestion(dns_packet, &pos);
    }
    return pos;
}

/// Skips a single resource record.
pub fn skipResourceRecord(dns_packet: []const u8, pos: *usize) !void {
    _ = try scanResourceRecord(dns_packet, pos);
}

/// Scans a single resource record and advances `pos`.
pub fn scanResourceRecord(dns_packet: []const u8, pos: *usize) !ResourceRecordInfo {
    const start = pos.*;
    try skipName(dns_packet, pos);
    return scanRecordAfterName(dns_packet, start, pos);
}

/// The caller has already decoded the owner starting at `start`.
pub fn scanRecordAfterName(dns_packet: []const u8, start: usize, pos: *usize) !ResourceRecordInfo {
    if (pos.* + 10 > dns_packet.len) return error.PacketTooShort;

    const rtype = std.mem.readInt(u16, dns_packet[pos.*..][0..2], .big);
    const class = std.mem.readInt(u16, dns_packet[pos.* + 2 ..][0..2], .big);
    const ttl_offset = pos.* + 4;
    const ttl = std.mem.readInt(u32, dns_packet[pos.* + 4 ..][0..4], .big);
    const rdlength = std.mem.readInt(u16, dns_packet[pos.* + 8 ..][0..2], .big);
    pos.* += 10;

    if (pos.* + rdlength > dns_packet.len) return error.PacketTooShort;
    const rdata_start = pos.*;
    pos.* += rdlength;

    return .{
        .start = start,
        .end = pos.*,
        .rtype = rtype,
        .class = class,
        .ttl = ttl,
        .ttl_offset = ttl_offset,
        .rdata_start = rdata_start,
        .rdata_end = pos.*,
    };
}
