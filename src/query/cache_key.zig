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

/// Borrowed until the next variant encoding. Neither cache retains this slice.
pub fn parsedVariant(packet_bytes: []const u8, name: []const u8, arcount: u16, opt: dns.edns.parser.Summary, transport: TransportProfile) ?[]const u8 {
    return dns.query_variant.encodeParsed(packet_bytes, name, arcount, opt, transport, &variant_scratch) catch null;
}

/// Returns a thread-local borrowed key valid until the next packet-key build on this thread.
pub fn packet(
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    vary_by_source: bool,
    query_packet: []const u8,
    transport: TransportProfile,
) ![]const u8 {
    return packetWithVariant(qname, qtype, qclass, listener_name, source_addr, vary_by_source, try dns.query_variant.encode(query_packet, transport, &variant_scratch));
}

pub fn packetWithVariant(
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    vary_by_source: bool,
    variant: []const u8,
) ![]const u8 {
    return cache.key.encodePacket(.{
        .qname = qname,
        .qtype = qtype,
        .qclass = qclass,
        .listener = listener_name orelse "",
        .source = if (vary_by_source) sourceKey(source_addr) else .none,
        .variant = variant,
    }, &packet_key_scratch);
}

/// Returns a thread-local borrowed key valid until the next response-key build on this thread.
pub fn response(
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    upstream_name: []const u8,
    matched_rule_index: ?usize,
    query_packet: []const u8,
    transport: TransportProfile,
) ![]const u8 {
    return responseWithVariant(qname, qtype, qclass, listener_name, upstream_name, matched_rule_index, try dns.query_variant.encode(query_packet, transport, &variant_scratch));
}

pub fn responseWithVariant(
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    upstream_name: []const u8,
    matched_rule_index: ?usize,
    variant: []const u8,
) ![]const u8 {
    // Zero denotes the default route. Check the index before adding one.
    var rule_id: u32 = 0;
    if (matched_rule_index) |idx| {
        if (idx >= std.math.maxInt(u32)) return error.RuleIndexOverflow;
        rule_id = @intCast(idx + 1);
    }
    return cache.key.encodeResponse(.{
        .qname = qname,
        .qtype = qtype,
        .qclass = qclass,
        .listener = listener_name orelse "",
        .upstream = upstream_name,
        .matched_rule_id = rule_id,
        .variant = variant,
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
