// Commits final DNS packets to the two query-owned caches.

const cache = @import("../cache/mod.zig");
const cache_key = @import("cache_key.zig");
const logger = @import("../observability/logger.zig");

const SCOPE = "query.cache_write";

pub fn packet(
    packet_cache: *cache.PacketCache,
    key: []const u8,
    qtype: u16,
    response_packet: []const u8,
    policy_epoch: u64,
    request_id: []const u8,
) bool {
    if (policy_epoch != cache.policy_epoch.current()) return false;
    return packet_cache.store(key, response_packet, qtype, policy_epoch) catch |err| {
        logger.warnWithId(SCOPE, request_id, "Packet Cache 写入失败: error={any}", .{err});
        return false;
    };
}

pub const ResponseInput = struct {
    listener_name: ?[]const u8,
    query_packet: []const u8,
    normalized_qname: ?[]const u8,
    qtype: u16,
    qclass: u16,
    upstream_name: []const u8,
    matched_rule_index: ?usize,
    transport_profile: cache_key.TransportProfile,
};

pub fn response(
    response_cache: *cache.ResponseCache,
    input: ResponseInput,
    response_packet: []const u8,
    policy_epoch: u64,
    request_id: []const u8,
) bool {
    if (policy_epoch != cache.policy_epoch.current()) return false;
    const qname = input.normalized_qname orelse return false;
    const key = cache_key.response(
        qname,
        input.qtype,
        input.qclass,
        input.listener_name,
        input.upstream_name,
        input.matched_rule_index,
        input.query_packet,
        input.transport_profile,
    ) catch return false;
    return responseWithKey(response_cache, key, input.qtype, response_packet, policy_epoch, request_id);
}

pub fn responseWithKey(response_cache: *cache.ResponseCache, key: []const u8, qtype: u16, response_packet: []const u8, policy_epoch: u64, request_id: []const u8) bool {
    if (policy_epoch != cache.policy_epoch.current()) return false;
    return response_cache.store(key, response_packet, qtype, policy_epoch) catch |err| {
        logger.warnWithId(SCOPE, request_id, "Response Cache 写入失败: error={any}", .{err});
        return false;
    };
}
