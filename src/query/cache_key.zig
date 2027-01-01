// Builds borrowed Packet Cache and Response Cache keys from query state.

const std = @import("std");
const cache = @import("../cache/mod.zig");
const dns = @import("../wire/dns/mod.zig");
const platform = @import("../platform/mod.zig");

pub const TransportProfile = dns.query_variant.TransportProfile;
pub const SourceAddress = cache.key.SourceAddress;

const VARIANT_SCRATCH_BYTES: usize = 4096;
const KEY_SCRATCH_BYTES: usize = 8192;

threadlocal var variant_scratch: [VARIANT_SCRATCH_BYTES]u8 = undefined;
threadlocal var packet_key_scratch: [KEY_SCRATCH_BYTES]u8 = undefined;
threadlocal var response_key_scratch: [KEY_SCRATCH_BYTES]u8 = undefined;

pub const Variant = struct {
    wire_name: []const u8,
    bytes: []const u8,

    fn fromPacket(packet_bytes: []const u8, transport: TransportProfile) !Variant {
        var buf: [dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
        const parsed = try dns.parseRequestWithHeaderIntoBuffer(packet_bytes, &buf);
        return parsedVariant(packet_bytes, parsed.wire_name_len, true, parsed.header.arcount, parsed.opt, transport) orelse error.UncacheableQuery;
    }
};

threadlocal var lower_wire: [dns.name.MAX_WIRE_BYTES]u8 = undefined;

/// Both keys borrow the same validated wire name and options until the next encoding.
pub fn parsedVariant(packet_bytes: []const u8, wire_len: u8, fold_case: bool, arcount: u16, opt: dns.edns.parser.Summary, transport: TransportProfile) ?Variant {
    if (wire_len == 0) return null;
    const wire_name = packet_bytes[dns.framing.HEADER_BYTES..][0..wire_len];
    return .{
        .wire_name = if (fold_case) std.ascii.lowerString(&lower_wire, wire_name) else wire_name,
        .bytes = dns.query_variant.encodeParsed(packet_bytes, arcount, opt, transport, &variant_scratch) catch return null,
    };
}

/// Returns a thread-local borrowed key valid until the next packet-key build on this thread.
pub fn packet(
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    vary_by_source: bool,
    query_packet: []const u8,
    transport: TransportProfile,
) ![]const u8 {
    return packetWithVariant(qtype, qclass, listener_name, source_addr, vary_by_source, try Variant.fromPacket(query_packet, transport));
}

pub fn packetWithVariant(
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    vary_by_source: bool,
    variant: Variant,
) ![]const u8 {
    return cache.key.encodePacket(.{
        .qname = variant.wire_name,
        .qtype = qtype,
        .qclass = qclass,
        .listener = listener_name orelse "",
        .source = if (vary_by_source) sourceKey(source_addr) else .none,
        .variant = variant.bytes,
    }, &packet_key_scratch);
}

/// Returns a thread-local borrowed key valid until the next response-key build on this thread.
pub fn response(
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    upstream_name: []const u8,
    matched_rule_index: ?usize,
    query_packet: []const u8,
    transport: TransportProfile,
) ![]const u8 {
    return responseWithVariant(qtype, qclass, listener_name, upstream_name, matched_rule_index, try Variant.fromPacket(query_packet, transport));
}

pub fn responseWithVariant(
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    upstream_name: []const u8,
    matched_rule_index: ?usize,
    variant: Variant,
) ![]const u8 {
    // Zero denotes the default route. Check the index before adding one.
    var rule_id: u32 = 0;
    if (matched_rule_index) |idx| {
        if (idx >= std.math.maxInt(u32)) return error.RuleIndexOverflow;
        rule_id = @intCast(idx + 1);
    }
    return cache.key.encodeResponse(.{
        .qname = variant.wire_name,
        .qtype = qtype,
        .qclass = qclass,
        .listener = listener_name orelse "",
        .upstream = upstream_name,
        .matched_rule_id = rule_id,
        .variant = variant.bytes,
    }, &response_key_scratch);
}

fn sourceKey(source_addr: ?platform.compat.dns_resolve.Address) SourceAddress {
    const source = source_addr orelse return .none;
    const bytes = source.getIpBytes() catch return .none;
    return switch (bytes) {
        .ip4 => |value| .{ .ip4 = value },
        .ip6 => |value| .{ .ip6 = value },
    };
}
