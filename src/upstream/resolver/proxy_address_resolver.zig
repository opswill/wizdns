// upstream/resolver/proxy_address_resolver.zig - ProtocolResolver-backed proxy hostname resolver.

const std = @import("std");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const socks5 = @import("../../transport/socks5/mod.zig");
const upstream_async = @import("../async_operation.zig");
const address_query = @import("../../wire/dns/mod.zig").address_query;

const dns_resolve = platform.compat.dns_resolve;
const compat_signal = platform.compat.signal;
const BOOTSTRAP_REQUEST_ID: [8]u8 = "bootprxy".*;
const SCOPE = "upstream.resolver";

pub fn proxyAddressResolver(comptime Resolver: type, resolver: *Resolver) socks5.ProxyAddressResolver {
    return .{
        .ptr = resolver,
        .vtable = &.{
            .resolve = struct {
                fn f(ptr: *anyopaque, hostname: []const u8, port: u16, allocator: std.mem.Allocator) anyerror!dns_resolve.Address {
                    const self: *Resolver = @ptrCast(@alignCast(ptr));
                    return resolveProxyHostViaBootstrapResolver(Resolver, self, hostname, port, allocator);
                }
            }.f,
        },
    };
}

const BootstrapWait = struct {
    io: std.Io,
    done: std.Io.Event = .unset,
    completion: upstream_async.UpstreamCompletion = .canceled,

    fn complete(ctx: *anyopaque, _: u64, completion: upstream_async.UpstreamCompletion) void {
        const self: *BootstrapWait = @ptrCast(@alignCast(ctx));
        self.completion = completion;
        self.done.set(self.io);
    }
};

fn resolveProxyHostViaBootstrapResolver(
    comptime Resolver: type,
    resolver: *Resolver,
    hostname: []const u8,
    port: u16,
    allocator: std.mem.Allocator,
) !dns_resolve.Address {
    try std.Io.net.HostName.validate(hostname);

    for ([_]u16{ 1, 28 }) |qtype| {
        if (compat_signal.shouldStop()) return error.Interrupted;

        const query_packet = try address_query.buildQueryPacket(allocator, hostname, qtype);
        defer allocator.free(query_packet);

        var wait = BootstrapWait{ .io = resolver.io };
        _ = resolver.submitRuntimeAsync(.{
            .name = hostname,
            .qtype = qtype,
            .query_packet = query_packet,
            .request_id = BOOTSTRAP_REQUEST_ID,
            .generation = 1,
            .completion_ctx = &wait,
            .completion_fn = BootstrapWait.complete,
        }) catch |err| {
            logger.warn(SCOPE, "Bootstrap query submit failed: upstream={s} host={s} qtype={d} error={s}", .{ resolver.name, hostname, qtype, @errorName(err) });
            return err;
        };

        wait.done.waitUncancelable(wait.io);
        defer wait.completion.deinit();

        switch (wait.completion) {
            .ok => |ok| {
                if (try extractAddress(allocator, ok.body.slice(), port)) |addr| {
                    logger.info(SCOPE, "Bootstrap resolved host: upstream={s} host={s}", .{ resolver.name, hostname });
                    return addr;
                }
            },
            .failed, .rejected => |err| {
                logger.warn(SCOPE, "Bootstrap query failed: upstream={s} host={s} qtype={d} error={s}", .{ resolver.name, hostname, qtype, @errorName(err) });
                return err;
            },
            .canceled => return error.Canceled,
        }
    }

    return error.UnknownHostName;
}

fn extractAddress(allocator: std.mem.Allocator, response: []const u8, port: u16) !?dns_resolve.Address {
    const answer = try address_query.firstAddressAnswer(allocator, response) orelse return null;
    switch (answer) {
        .ipv4 => |ip4| return dns_resolve.initIp4(ip4, port),
        .ipv6 => |ip6| return dns_resolve.initIp6(ip6, port, 0, 0),
    }
}
