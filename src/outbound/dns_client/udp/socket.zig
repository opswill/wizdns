// UDP upstream socket and proxy connection management.

const std = @import("std");
const retirement = @import("../../../runtime/socket_retirement.zig");
const protocol = @import("../protocol.zig");
const platform = @import("../../../platform/mod.zig");
const logger = @import("../../../observability/logger.zig");
const socks5 = @import("../../../transport/socks5/mod.zig");

const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;

const SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

fn configureSocketBuffers(sock: compat_socket.socket_t, comptime scope: []const u8, label: []const u8) void {
    compat_socket.setRecvBufferBytes(sock, SOCKET_BUFFER_BYTES) catch |err| {
        logger.warn(scope, "设置 UDP upstream 接收缓冲区失败: path={s} error={s}", .{ label, @errorName(err) });
    };
    compat_socket.setSendBufferBytes(sock, SOCKET_BUFFER_BYTES) catch |err| {
        logger.warn(scope, "设置 UDP upstream 发送缓冲区失败: path={s} error={s}", .{ label, @errorName(err) });
    };
}

pub const Connection = struct {
    socket_fd: ?compat_socket.socket_t = null,
    proxy_assoc: ?socks5.UdpAssociate = null,
    connected: bool = false,
    socket_retirement: ?retirement.Sink = null,

    pub fn ensureConnected(
        self: *Connection,
        allocator: std.mem.Allocator,
        config: protocol.ProtocolConfig,
        address: dns_resolve.Address,
        proxy_address: ?dns_resolve.Address,
        comptime scope: []const u8,
    ) !void {
        if (self.connected and self.socket_fd != null) return;
        self.close();
        self.socket_retirement = config.socket_retirement;

        if (config.proxy) |proxy| {
            var assoc = if (proxy_address) |proxy_addr|
                try socks5.beginUdpAssociateResolved(allocator, proxy, proxy_addr, address, config.timeout_ms)
            else
                try socks5.beginUdpAssociate(allocator, proxy, address, config.timeout_ms);
            assoc.bindRetirement(config.socket_retirement);
            errdefer assoc.deinit();
            try compat_socket.setNonBlocking(assoc.udp_fd, true);
            configureSocketBuffers(assoc.udp_fd, scope, "socks5");

            self.socket_fd = assoc.udp_fd;
            self.proxy_assoc = assoc;
            self.connected = true;
            logger.debug(scope, "UDP SOCKS5 association 已启动: upstream={s}:{d} proxy={s}:{d}", .{ config.address, config.port, proxy.address, proxy.port });
            return;
        }

        const sock = try compat_socket.socketNonBlockingCloseOnExec(
            address.family(),
            compat_socket.SOCK.DGRAM,
            compat_socket.IPPROTO.UDP,
        );
        errdefer compat_socket.close(sock);
        configureSocketBuffers(sock, scope, "direct");

        compat_socket.connect(sock, address.sockaddrConst(), address.getOsSockLen()) catch |err| {
            if (err != error.WouldBlock and err != error.Interrupted) return err;
        };

        self.socket_fd = sock;
        self.connected = true;
        logger.debug(scope, "UDP socket 已连接: upstream={s}:{d}", .{ config.address, config.port });
    }

    pub fn close(self: *Connection) void {
        if (self.proxy_assoc) |*assoc| {
            assoc.deinit();
            self.proxy_assoc = null;
            self.socket_fd = null;
            self.connected = false;
            return;
        }
        if (self.socket_fd) |fd| {
            retirement.close(self.socket_retirement, fd);
            self.socket_fd = null;
        }
        self.connected = false;
    }
};
