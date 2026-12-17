// src/app/upstream_factory.zig - upstream construction helpers for server startup

const std = @import("std");
const config = @import("../config/mod.zig");
const upstream_plan = @import("upstream_plan.zig");
const stop_source = @import("../runtime/stop_source.zig");
const socks5 = @import("../transport/socks5/mod.zig");
const upstream = @import("../upstream/mod.zig");

pub fn findFirstDirectServerIndex(cfg: *const config.types.Config) ?usize {
    // 默认 bootstrap server 选取“第一个不走 proxy 的 upstream.server”，
    // 避免“代理地址的域名解析还要再经过代理”形成自举递归。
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
