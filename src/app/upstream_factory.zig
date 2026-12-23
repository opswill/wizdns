// src/app/upstream_factory.zig - upstream construction helpers for server startup

const std = @import("std");
const config = @import("../config/mod.zig");
const upstream_plan = @import("upstream_plan.zig");
const stop_source = @import("../runtime/stop_source.zig");
const socks5 = @import("../transport/socks5/mod.zig");
const metrics = @import("../observability/metrics.zig");
const metrics_sources = @import("metrics_sources.zig");
const upstream = @import("../upstream/mod.zig");

pub fn findFirstDirectServerIndex(cfg: *const config.types.Config) ?usize {
    // A proxied bootstrap could depend on resolving its own proxy.
    for (cfg.upstreams, 0..) |up_cfg, idx| {
        switch (up_cfg) {
            .server => |s| if (s.proxy == null) return idx,
            .group => {},
        }
    }
    return null;
}

pub fn findDirectServerIndexByName(cfg: *const config.types.Config, name: []const u8) ?usize {
    for (cfg.upstreams, 0..) |up_cfg, idx| {
        switch (up_cfg) {
            .server => |s| if (s.proxy == null and std.mem.eql(u8, s.name, name)) return idx,
            .group => {},
        }
    }
    return null;
}

pub fn initServerUpstream(
    io: std.Io,
    allocator: std.mem.Allocator,
    name: []const u8,
    protocol_name: []const u8,
    address: []const u8,
    port: u16,
    tls: ?config.types.TLSConfig,
    proxy: ?config.types.ProxyConfig,
    timeout: ?u32,
    query_concurrency: ?usize,
    proxy_resolver: ?socks5.ProxyAddressResolver,
    process_stop: *stop_source.Source,
) !*upstream.Server {
    const plan = try upstream_plan.create(name, protocol_name, address, port, tls, proxy, proxy_resolver, timeout, query_concurrency);
    var protocol_resolver = try upstream.ProtocolResolver.init(io, name, allocator, plan);
    protocol_resolver.process_stop = process_stop;

    const serv = allocator.create(upstream.Server) catch |err| {
        protocol_resolver.deinit();
        return err;
    };
    errdefer allocator.destroy(serv);

    serv.* = .{
        .name = name,
        .allocator = allocator,
        .resolver = protocol_resolver,
    };
    errdefer serv.deinit();
    try serv.resolver.ensureRuntime();
    return serv;
}

/// Consumes the target on both success and failure.
pub fn registerOwned(
    map: *std.StringHashMap(upstream.Upstream),
    target: upstream.Upstream,
    collector: ?*metrics.MetricsCollector,
) !void {
    errdefer target.deinit(map.allocator);
    const name = target.getName();
    try map.putNoClobber(name, target);
    errdefer _ = map.remove(name);

    if (collector) |sink| switch (target) {
        .server => |server| try sink.attachUpstream(server, metrics_sources.snapshotUpstreamMetrics),
        .group => |group| try sink.attachUpstreamGroup(group, metrics_sources.snapshotUpstreamGroupMetrics),
    };
}
