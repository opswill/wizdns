// Canonicalizes DNS request semantics used by packet-cache keys.

const std = @import("std");
const packet_reader = @import("packet_reader.zig");
const wire_scan = @import("wire_scan.zig");
const edns_parser = @import("edns/parser.zig");
const edns_types = @import("edns/types.zig");

pub const TransportProfile = enum(u8) {
    datagram,
    stream,
};

pub fn encode(
    dns_packet: []const u8,
    transport: TransportProfile,
    out: []u8,
) ![]const u8 {
    const header = try packet_reader.parseHeader(dns_packet);
    if (header.qdcount != 1) return error.UnsupportedQuestionCount;
    if (header.ancount != 0 or header.nscount != 0) return error.UnsupportedQuerySection;

    var pos: usize = 12;
    var name_buf: [255]u8 = undefined;
    const name = try wire_scan.canonicalNameInto(dns_packet, &pos, &name_buf);
    // Text query names cannot distinguish a literal dot from a label boundary.
    var label_pos: usize = 0;
    while (name[label_pos] != 0) {
        const end = label_pos + 1 + name[label_pos];
        if (std.mem.findScalar(u8, name[label_pos + 1 .. end], '.') != null) return error.UncacheableQueryName;
        label_pos = end;
    }
    if (pos + 4 > dns_packet.len) return error.PacketTooShort;
    pos += 4;

    var writer = std.Io.Writer.fixed(out);
    try writer.writeByte(2);
    try writer.writeInt(u16, std.mem.readInt(u16, dns_packet[2..4], .big), .big);
    try writer.writeByte(@backingInt(transport));

    if (header.arcount == 0) {
        if (pos != dns_packet.len) return error.TrailingQueryData;
        try writer.writeByte(0);
        return writer.buffered();
    }

    var opt_found = false;
    for (0..header.arcount) |_| {
        const owner_is_root = pos < dns_packet.len and dns_packet[pos] == 0;
        const rr = try wire_scan.scanResourceRecord(dns_packet, &pos);
        if (rr.rtype != 41) return error.UnsupportedAdditionalRecord;
        if (!owner_is_root) return error.InvalidEdnsOptName;
        if (opt_found) return error.DuplicateEdnsOpt;
        opt_found = true;

        try writer.writeByte(1);
        const ttl = std.mem.readInt(u32, dns_packet[rr.ttl_offset..][0..4], .big);
        try writer.writeByte(@intCast((ttl >> 16) & 0xff));
        try writer.writeByte(@intCast((ttl >> 24) & 0xff));
        try writer.writeInt(u16, @intCast(ttl & 0xffff), .big);
        try writer.writeInt(u16, if (transport == .datagram) @max(rr.class, 512) else 0, .big);

        var options = edns_parser.OptionIterator.init(dns_packet[rr.rdata_start..rr.rdata_end]);
        var has_padding = false;
        var has_cookie = false;
        while (try options.next()) |option| {
            if (option.code == .PADDING) {
                has_padding = true;
                continue;
            }
            if (option.code == .COOKIE) {
                has_cookie = true;
                continue;
            }
            try writer.writeInt(u16, option.code.toU16(), .big);
            try writer.writeInt(u16, @intCast(option.data.len), .big);
            if (option.code == .CLIENT_SUBNET) {
                try writeCanonicalEcs(&writer, option.data);
            } else {
                try writer.writeAll(option.data);
            }
        }
        if (has_padding) {
            try writer.writeInt(u16, edns_types.OptionCode.PADDING.toU16(), .big);
            try writer.writeInt(u16, 0, .big);
        }
        if (has_cookie) {
            try writer.writeInt(u16, edns_types.OptionCode.COOKIE.toU16(), .big);
            try writer.writeInt(u16, 0, .big);
        }
    }

    if (pos != dns_packet.len) return error.TrailingQueryData;
    if (!opt_found) try writer.writeByte(0);
    return writer.buffered();
}

fn writeCanonicalEcs(writer: *std.Io.Writer, data: []const u8) !void {
    const ecs = try edns_types.EcsOption.parse(data);
    try writer.writeInt(u16, ecs.family, .big);
    try writer.writeByte(ecs.source_prefix_length);
    try writer.writeByte(ecs.scope_prefix_length);
    if (ecs.address.len == 0) return;

    try writer.writeAll(ecs.address[0 .. ecs.address.len - 1]);
    var last = ecs.address[ecs.address.len - 1];
    const rem = ecs.source_prefix_length % 8;
    if (rem != 0) {
        const host_bits: u3 = @intCast(8 - rem);
        last &= @as(u8, 0xff) << host_bits;
    }
    try writer.writeByte(last);
}
