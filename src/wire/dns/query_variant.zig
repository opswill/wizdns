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
    return encodeParsed(dns_packet, parsed.header.arcount, parsed.opt, transport, out);
}

/// The question and OPT summary must refer to the original, unchanged request.
pub fn encodeParsed(dns_packet: []const u8, arcount: u16, opt: edns_parser.Summary, transport: TransportProfile, out: []u8) ![]const u8 {
    if (arcount != @as(u16, @intFromBool(opt.rdata_start != 0))) return error.UnsupportedAdditionalRecord;
    if (out.len < 5) return error.WriteFailed;
    out[0..5].* = .{ 2, dns_packet[2], dns_packet[3], @backingInt(transport), @intCast(arcount) };
    const record = opt.view(dns_packet) orelse return out[0..5];
    if (out.len < 11) return error.WriteFailed;
    out[5] = record.version;
    out[6] = record.extended_rcode;
    std.mem.writeInt(u16, out[7..9], (@as(u16, @intFromBool(record.dnssec_ok)) << 15) | record.z, .big);
    std.mem.writeInt(u16, out[9..11], if (transport == .datagram) @max(record.udp_size, 512) else 0, .big);
    var writer = std.Io.Writer.fixed(out);
    writer.end = 11;
    // The validated summary already covers every option when only presence matters.
    if (!opt.presence_only) {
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
    }
    if (record.presence.padding) {
        try writer.writeInt(u16, edns_types.OptionCode.PADDING.toU16(), .big);
        try writer.writeInt(u16, 0, .big);
    }
    if (record.presence.cookie) {
        try writer.writeInt(u16, edns_types.OptionCode.COOKIE.toU16(), .big);
        try writer.writeInt(u16, 0, .big);
    }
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
