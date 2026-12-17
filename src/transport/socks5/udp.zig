// transport/socks5/udp.zig - SOCKS5 UDP ASSOCIATE setup and datagram framing.

const std = @import("std");
const retirement = @import("../../runtime/socket_retirement.zig");
const negotiation = @import("negotiation.zig");
const shared = @import("address.zig");
const platform = @import("../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;

/// Receive errors for a consumed datagram that leave the association usable.
pub fn isDiscardableUdpError(err: anyerror) bool {
    return switch (err) {
        error.Socks5UdpRelayMismatch,
        error.Socks5UdpTargetMismatch,
        error.InvalidSocks5UdpPacket,
        error.Socks5UdpFragmentNotSupported,
        error.UnsupportedSocks5Atyp,
        error.MessageTooLarge,
        error.BufferTooSmall,
        => true,
        else => false,
    };
}

pub const UdpAssociate = struct {
    allocator: ?std.mem.Allocator = null,
    control_fd: compat_socket.socket_t,
    udp_fd: compat_socket.socket_t,
    relay_addr: dns_resolve.Address,
    target_addr: dns_resolve.Address,
    udp_buf: ?[]u8 = null,
    setup: ?negotiation.AsyncNegotiation = null,
    setup_deadline_ns: ?u64 = null,
    socket_retirement: ?retirement.Sink = null,

    /// Bind before exposing either socket to an event owner.
    pub fn bindRetirement(self: *UdpAssociate, sink: ?retirement.Sink) void {
        self.socket_retirement = sink;
        if (self.setup) |*setup| setup.socket_retirement = sink;
    }

    /// Advance setup without waiting, checking its deadline against owner monotonic time.
    pub fn driveSetup(self: *UdpAssociate, now_ns: u64, readable: bool, writable: bool) !bool {
        const setup = if (self.setup) |*value| value else return true;
        if (self.setup_deadline_ns) |deadline| {
            if (now_ns >= deadline) return error.Timeout;
        }
        if (try setup.drive(readable, writable) == .pending) return false;
        var relay = try setup.boundAddress(self.allocator.?);
        if (relay.getPort() == 0) return error.InvalidSocks5RelayAddress;
        if (relay.isUnspecified()) relay = try deriveRelayFromPeer(self.control_fd, relay.getPort());
        if (relay.family() != self.relay_addr.family()) return error.InvalidSocks5RelayAddress;
        self.relay_addr = relay;
        self.control_fd = try setup.takeSocket();
        self.setup = null;
        self.setup_deadline_ns = null;
        return true;
    }

    /// An established association ends with its control connection. Never waits.
    pub fn checkControl(self: *const UdpAssociate) !void {
        if (self.setup != null) return;
        var byte: [1]u8 = undefined;
        while (true) {
            const n = compat_net.recv(self.control_fd, &byte, compat_net.MSG.PEEK) catch |err| switch (err) {
                error.WouldBlock => return,
                error.Interrupted => continue,
                else => return err,
            };
            if (n == 0) return error.ConnectionClosed;
            return error.InvalidSocks5Reply;
        }
    }

    pub fn deinit(self: *UdpAssociate) void {
        retirement.close(self.socket_retirement, self.udp_fd);
        if (self.setup) |*setup| setup.deinit() else retirement.close(self.socket_retirement, self.control_fd);
        self.setup = null;
        if (self.allocator) |allocator| {
            if (self.udp_buf) |buf| allocator.free(buf);
        }
        self.udp_buf = null;
    }

    pub fn sendPayloadNoWait(self: *UdpAssociate, payload: []const u8) !void {
        if (self.setup != null) return error.WouldBlock;
        var header: [3 + 1 + 16 + 2]u8 = undefined;
        var addr_tmp: [16]u8 = undefined;
        const addr_info = try shared.addrToAtypAndBytes(self.target_addr, &addr_tmp);
        const target_port_be = try self.target_addr.getPortNetworkBytes();

        var off: usize = 0;
        header[off] = 0x00;
        off += 1;
        header[off] = 0x00;
        off += 1;
        header[off] = 0x00;
        off += 1;
        header[off] = addr_info.atyp;
        off += 1;
        @memcpy(header[off .. off + addr_info.addr_len], addr_tmp[0..addr_info.addr_len]);
        off += addr_info.addr_len;
        @memcpy(header[off .. off + 2], &target_port_be);
        off += 2;

        if (payload.len > shared.MAX_SOCKS5_UDP_PAYLOAD) return error.BufferTooSmall;
        const total_len = off + payload.len;

        var iov = [_]compat_net.iovec_const_t{
            compat_net.makeConstIovec(header[0..off]),
            compat_net.makeConstIovec(payload),
        };
        const msg = compat_net.makeSendMsg(self.relay_addr.sockaddrConst(), self.relay_addr.getOsSockLen(), iov[0..], null, 0);

        const sent = while (true) {
            break compat_net.sendmsg(self.udp_fd, &msg, 0) catch |err| switch (err) {
                error.Interrupted => continue,
                else => return err,
            };
        };
        if (sent != total_len) return error.ShortWrite;
    }

    pub fn recvPayloadNoWait(self: *UdpAssociate, out: []u8) !usize {
        if (self.setup != null) return error.WouldBlock;
        const buf = self.udp_buf orelse return error.Socks5UdpBufferMissing;

        var from = try dns_resolve.Address.wildcardForFamily(self.relay_addr.family());
        var from_len: compat_socket.socklen_t = from.getOsSockLen();
        const nread = while (true) {
            break compat_net.recvfrom(self.udp_fd, buf, 0, from.sockaddrMut(), &from_len) catch |err| switch (err) {
                error.Interrupted => continue,
                else => return err,
            };
        };
        from.len = from_len;
        if (!sameAddressAndPort(from, self.relay_addr)) return error.Socks5UdpRelayMismatch;

        if (nread < shared.UDP_HEADER_FIXED + 1 + 2) return error.InvalidSocks5UdpPacket;
        if (buf[0] != 0 or buf[1] != 0) return error.InvalidSocks5UdpPacket;
        if (buf[2] != 0) return error.Socks5UdpFragmentNotSupported;

        const atyp = buf[3];
        var off: usize = 4;
        const addr_port_len: usize = switch (atyp) {
            shared.ATYP_IPV4 => 4 + 2,
            shared.ATYP_IPV6 => 16 + 2,
            else => return error.UnsupportedSocks5Atyp,
        };
        if (nread < off + addr_port_len) return error.InvalidSocks5UdpPacket;

        if (!shared.udpHeaderMatchesTarget(self.target_addr, atyp, buf[off .. off + addr_port_len])) {
            return error.Socks5UdpTargetMismatch;
        }
        off += addr_port_len;

        const payload_len = nread - off;
        if (payload_len > out.len) return error.BufferTooSmall;
        @memcpy(out[0..payload_len], buf[off..nread]);
        return payload_len;
    }
};

pub fn deriveRelayFromPeer(control_fd: compat_socket.socket_t, relay_port: u16) !dns_resolve.Address {
    var peer_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var peer_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
    try compat_socket.getpeername(control_fd, @ptrCast(&peer_storage), &peer_len);

    var relay = dns_resolve.Address.fromSockaddrStorage(peer_storage, peer_len);
    try relay.setPort(relay_port);
    return relay;
}

/// Start UDP association with a pre-resolved proxy address without blocking DNS resolution.
pub fn beginUdpAssociateResolved(
    allocator: std.mem.Allocator,
    proxy: shared.ProxyConfig,
    proxy_addr: dns_resolve.Address,
    target: dns_resolve.Address,
    timeout_ms: u32,
) !UdpAssociate {
    const udp_buf = try allocator.alloc(u8, shared.SOCKS5_UDP_PACKET_CAPACITY);
    errdefer allocator.free(udp_buf);
    const udp_fd = try compat_socket.socketNonBlockingCloseOnExec(proxy_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    errdefer compat_socket.close(udp_fd);
    var local = try dns_resolve.Address.wildcardForFamily(proxy_addr.family());
    try compat_socket.bind(udp_fd, local.sockaddrConst(), local.getOsSockLen());
    try compat_socket.getsockname(udp_fd, local.sockaddrMut(), &local.len);
    var setup = negotiation.AsyncNegotiation.initResolved(proxy, local, proxy_addr);
    setup.command = shared.CMD_UDP_ASSOCIATE;
    errdefer setup.deinit();
    _ = try setup.drive(false, false);
    return .{
        .allocator = allocator,
        .control_fd = setup.socketFd().?,
        .udp_fd = udp_fd,
        .relay_addr = proxy_addr,
        .target_addr = target,
        .udp_buf = udp_buf,
        .setup = setup,
        .setup_deadline_ns = compat_net.makeDeadlineNs(timeout_ms),
    };
}

/// Start UDP association. Owns both sockets; driveSetup completes the control handshake.
pub fn beginUdpAssociate(allocator: std.mem.Allocator, proxy: shared.ProxyConfig, target: dns_resolve.Address, timeout_ms: u32) !UdpAssociate {
    const proxy_addr = try shared.resolveProxyAddress(allocator, proxy);
    return beginUdpAssociateResolved(allocator, proxy, proxy_addr, target, timeout_ms);
}

fn sameAddressAndPort(a: dns_resolve.Address, b: dns_resolve.Address) bool {
    if (a.getPort() != b.getPort()) return false;
    const a_ip = a.getIpBytes() catch return false;
    const b_ip = b.getIpBytes() catch return false;
    return switch (a_ip) {
        .ip4 => |a4| switch (b_ip) {
            .ip4 => |b4| std.mem.eql(u8, &a4, &b4),
            else => false,
        },
        .ip6 => |a6| switch (b_ip) {
            .ip6 => |b6| std.mem.eql(u8, &a6, &b6),
            else => false,
        },
    };
}
