// Canonicalizes DNS request semantics used by packet-cache keys.

const std = @import("std");
const packet_reader = @import("packet_reader.zig");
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
    var name: [@import("name.zig").MAX_PRESENTATION_BYTES]u8 = undefined;
    const parsed = try packet_reader.readRequestSections(dns_packet, try packet_reader.parseHeader(dns_packet), &name);
    return encodeParsed(dns_packet, parsed.name, parsed.header.arcount, parsed.opt, transport, out);
}

/// The question and OPT summary must refer to the original, unchanged request.
pub fn encodeParsed(dns_packet: []const u8, name: []const u8, arcount: u16, opt: edns_parser.Summary, transport: TransportProfile, out: []u8) ![]const u8 {
    if (std.mem.findScalar(u8, name, '\\') != null) return error.UncacheableQueryName;
    if (arcount != @as(u16, @intFromBool(opt.rdata_start != 0))) return error.UnsupportedAdditionalRecord;
    var writer = std.Io.Writer.fixed(out);
    try writer.writeByte(2);
    try writer.writeInt(u16, std.mem.readInt(u16, dns_packet[2..4], .big), .big);
    try writer.writeByte(@backingInt(transport));

    if (opt.view(dns_packet)) |record| {
        try writer.writeByte(1);
        try writer.writeByte(record.version);
        try writer.writeByte(record.extended_rcode);
        try writer.writeInt(u16, (@as(u16, @intFromBool(record.dnssec_ok)) << 15) | record.z, .big);
        try writer.writeInt(u16, if (transport == .datagram) @max(record.udp_size, 512) else 0, .big);
        var options = edns_parser.OptionIterator.init(record.raw_options);
        while (try options.next()) |option| {
            if (option.code == .PADDING or option.code == .COOKIE) continue;
            try writer.writeInt(u16, option.code.toU16(), .big);
            try writer.writeInt(u16, @intCast(option.data.len), .big);
            if (option.code == .CLIENT_SUBNET) {
                try writeCanonicalEcs(&writer, option.data);
            } else {
                try writer.writeAll(option.data);
            }
        }
        if (record.presence.padding) {
            try writer.writeInt(u16, edns_types.OptionCode.PADDING.toU16(), .big);
            try writer.writeInt(u16, 0, .big);
        }
        if (record.presence.cookie) {
            try writer.writeInt(u16, edns_types.OptionCode.COOKIE.toU16(), .big);
            try writer.writeInt(u16, 0, .big);
        }
    } else try writer.writeByte(0);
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
