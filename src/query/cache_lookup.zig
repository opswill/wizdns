// Serves Packet Cache and Response Cache hits from query-owned positions.

const std = @import("std");
const cache = @import("../cache/mod.zig");
const ResponseBody = @import("../runtime/response_body.zig").ResponseBody;
const upstream = @import("../upstream/mod.zig");
const dns = @import("../wire/dns/mod.zig");
const cache_key = @import("cache_key.zig");

pub const Hit = struct {
    response: upstream.OwnedQueryResponse,
    needs_refresh: bool,
    refresh_timeout_ms: u32,
    key: []const u8,
};

pub fn lookup(
    store: *cache.packet_store.PacketStore,
    key: []const u8,
    request: []const u8,
    allocator: std.mem.Allocator,
) std.mem.Allocator.Error!?Hit {
    const result = try store.lookup(key, request, cache.policy_epoch.current(), allocator) orelse return null;
    const header = dns.parseHeader(result.packet) catch unreachable;
    return .{
        .response = .{ .body = ResponseBody.allocatorOwned(allocator, result.packet), .effective_rcode = header.rcode },
        .needs_refresh = result.is_stale or result.needs_prefetch,
        .refresh_timeout_ms = result.refresh_timeout_ms,
        .key = key,
    };
}

pub const ResponseInput = struct {
    listener_name: ?[]const u8,
    query_packet: []const u8,
    normalized_qname: []const u8,
    qtype: u16,
    qclass: u16,
    upstream_name: []const u8,
    matched_rule_index: ?usize,
    transport_profile: cache_key.TransportProfile,
};

pub fn response(
    response_cache: *cache.ResponseCache,
    input: ResponseInput,
    allocator: std.mem.Allocator,
) std.mem.Allocator.Error!?Hit {
    const key = cache_key.response(
        input.normalized_qname,
        input.qtype,
        input.qclass,
        input.listener_name,
        input.upstream_name,
        input.matched_rule_index,
        input.query_packet,
        input.transport_profile,
    ) catch return null;
    return lookup(response_cache, key, input.query_packet, allocator);
}
