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
    try sendConnectRequestForIp(sockfd, target, deadline_ns);
    try shared.readReplyAndDiscardBound(sockfd, deadline_ns);
    return sockfd;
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
    try sendConnectRequestForDomain(sockfd, hostname, port, deadline_ns);
    try shared.readReplyAndDiscardBound(sockfd, deadline_ns);

    return sockfd;
}

fn sendConnectRequestForIp(sockfd: compat_socket.socket_t, target: dns_resolve.Address, deadline_ns: ?u64) !void {
    var req: [4 + 16 + 2]u8 = undefined;
    try shared.sendAll(sockfd, try shared.buildCommandRequestForIp(&req, shared.CMD_CONNECT, target), deadline_ns);
}

fn sendConnectRequestForDomain(sockfd: compat_socket.socket_t, hostname: []const u8, port: u16, deadline_ns: ?u64) !void {
    if (hostname.len > 255) return error.InvalidHostName;

    var req: [4 + 1 + 255 + 2]u8 = undefined;
    var off: usize = 0;
    req[off] = shared.SOCKS5_VER;
    off += 1;
    req[off] = shared.CMD_CONNECT;
    off += 1;
    req[off] = 0x00;
    off += 1;
    req[off] = shared.ATYP_DOMAIN;
    off += 1;
    req[off] = @intCast(hostname.len);
    off += 1;
    @memcpy(req[off .. off + hostname.len], hostname);
    off += hostname.len;
    std.mem.writeInt(u16, req[off..][0..2], port, .big);
    off += 2;

    try shared.sendAll(sockfd, req[0..off], deadline_ns);
}
