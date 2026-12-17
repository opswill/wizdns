// Resolve upstream configuration and fixed driver/owner topology once at application assembly.
const std = @import("std");
const alpn = @import("../wire/mod.zig").alpn;
const config = @import("../config/types.zig");
const limits = @import("../runtime/limits.zig");
const resolver = @import("../upstream/resolver/resolver.zig");
const init_config = @import("../upstream/resolver/init_config.zig");
const socks5 = @import("../transport/socks5/mod.zig");

const MULTIPLEXED_QUERIES_PER_DRIVER: usize = 64;
const QUIC_QUERIES_PER_DRIVER: usize = 128;
pub const MAX_UPSTREAM_WORKERS: usize = 8;
pub const MAX_QUIC_UPSTREAM_WORKERS: usize = 4;

pub fn create(
    name: []const u8,
    protocol: []const u8,
    address: []const u8,
    port: u16,
    tls: ?config.TLSConfig,
    proxy: ?config.ProxyConfig,
    proxy_resolver: ?socks5.ProxyAddressResolver,
    timeout_ms: ?u32,
    query_concurrency: ?usize,
) !resolver.Plan {
    const derived = try init_config.derive(name, protocol, address, port, tls, proxy, proxy_resolver, timeout_ms);
    const capacity = query_concurrency orelse limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY;
    std.debug.assert(capacity > 0 and capacity <= limits.MAX_UPSTREAM_QUERY_CONCURRENCY);
    const owners = @max(@as(usize, 1), capacity / MULTIPLEXED_QUERIES_PER_DRIVER);
    const drivers = switch (derived.protocol_type) {
        .udp, .doh, .doh2 => owners,
        .tcp, .dot => @divCeil(capacity, resolver.STREAM_PIPELINE_DEPTH),
        .doh1 => capacity,
        .doh3, .doq => @max(@as(usize, 1), capacity / QUIC_QUERIES_PER_DRIVER),
    };
    const worker_cap = switch (derived.protocol_type) {
        .doh3, .doq => MAX_QUIC_UPSTREAM_WORKERS,
        else => MAX_UPSTREAM_WORKERS,
    };
    // Only the primary drivers negotiate. Extra H1 connections stay offline until
    // negotiation selects the serial protocol and the primary lanes are full.
    const fallback_h1 = if (derived.protocol_config.protocol == .doh and drivers < capacity) blk: {
        for (derived.protocol_config.tls_config.?.alpn_protocols orelse &alpn.DEFAULT_DOH_STREAM_ALPN) |token| {
            if (alpn.isHttp1(token)) break :blk capacity - drivers;
        }
        break :blk 0;
    } else 0;
    return .{
        .fallback_h1_drivers = fallback_h1,
        .config = derived,
        .capacity = capacity,
        .drivers = drivers,
        .workers = @min(@min(drivers, owners), worker_cap),
    };
}
