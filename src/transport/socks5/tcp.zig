// transport/socks5/tcp.zig - SOCKS5 TCP CONNECT setup.

const std = @import("std");
const shared = @import("address.zig");
const platform = @import("../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;

pub fn connectViaSocks5(
    allocator: std.mem.Allocator,
    proxy: shared.ProxyConfig,
    target: dns_resolve.Address,
    timeout_ms: u64,
) !compat_socket.socket_t {
    return connect(allocator, proxy, .{ .ip = target }, timeout_ms);
}

pub fn connectViaSocks5Host(
    allocator: std.mem.Allocator,
    proxy: shared.ProxyConfig,
    hostname: []const u8,
    port: u16,
    timeout_ms: u64,
) !compat_socket.socket_t {
    try std.Io.net.HostName.validate(hostname);
    if (hostname.len == 0 or hostname.len > 255) return error.InvalidHostName;

    return connect(allocator, proxy, .{ .domain = .{ .name = hostname, .port = port } }, timeout_ms);
}

const Target = union(enum) {
    ip: dns_resolve.Address,
    domain: struct { name: []const u8, port: u16 },
};

fn connect(allocator: std.mem.Allocator, proxy: shared.ProxyConfig, target: Target, timeout_ms: u64) !compat_socket.socket_t {
    const proxy_addr = try shared.resolveProxyAddress(allocator, proxy);

    const sockfd = try compat_socket.socketNonBlockingCloseOnExec(
        proxy_addr.family(),
        compat_socket.SOCK.STREAM,
        compat_socket.IPPROTO.TCP,
    );
    errdefer compat_socket.close(sockfd);

    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);

    compat_socket.connect(sockfd, proxy_addr.sockaddrConst(), proxy_addr.getOsSockLen()) catch |err| {
        if (err != error.WouldBlock and err != error.Interrupted) return err;
    };
    try compat_net.waitConnect(sockfd, deadline_ns);

    try shared.handshake(sockfd, proxy, deadline_ns);
    switch (target) {
        .ip => |ip| {
            var req: [4 + 16 + 2]u8 = undefined;
            try shared.sendAll(sockfd, try shared.buildCommandRequestForIp(&req, shared.CMD_CONNECT, ip), deadline_ns);
        },
        .domain => |domain| try sendConnectRequestForDomain(sockfd, domain.name, domain.port, deadline_ns),
    }
    try shared.readReplyAndDiscardBound(sockfd, deadline_ns);

    return sockfd;
}

fn sendConnectRequestForDomain(sockfd: compat_socket.socket_t, hostname: []const u8, port: u16, deadline_ns: ?u64) !void {
    var req: [4 + 1 + 255 + 2]u8 = undefined;
    req[0..5].* = .{ shared.SOCKS5_VER, shared.CMD_CONNECT, 0, shared.ATYP_DOMAIN, @intCast(hostname.len) };
    const end = 5 + hostname.len;
    @memcpy(req[5..end], hostname);
    std.mem.writeInt(u16, req[end..][0..2], port, .big);
    try shared.sendAll(sockfd, req[0 .. end + 2], deadline_ns);
}
