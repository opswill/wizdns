// Serves Packet Cache and Response Cache hits from query-owned positions.

const std = @import("std");
const cache = @import("../cache/mod.zig");
const ResponseBody = @import("../runtime/response_body.zig").ResponseBody;
const upstream = @import("../upstream/mod.zig");
const dns = @import("../wire/dns/mod.zig");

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
