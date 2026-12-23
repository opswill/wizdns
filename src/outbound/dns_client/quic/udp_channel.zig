// UDP channel setup and packet I/O shared by QUIC clients.

const std = @import("std");
const retirement = @import("../../../runtime/socket_retirement.zig");
const platform = @import("../../../platform/mod.zig");
const socks5 = @import("../../../transport/socks5/mod.zig");

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;
const ngtcp2 = platform.bindings.quic;

pub const Channel = struct {
    socket: compat_socket.socket_t,
    proxy_assoc: ?socks5.UdpAssociate,
    local_addr: dns_resolve.Address,
    socket_retirement: ?retirement.Sink = null,

    pub fn bindRetirement(self: *Channel, sink: ?retirement.Sink) void {
        self.socket_retirement = sink;
        if (self.proxy_assoc) |*assoc| assoc.bindRetirement(sink);
    }

    pub fn deinit(self: *Channel) void {
        if (self.proxy_assoc) |*assoc| {
            assoc.deinit();
            self.proxy_assoc = null;
            return;
        }
        retirement.close(self.socket_retirement, self.socket);
    }
};

/// Reads one datagram; null means a consumed packet was discarded.
pub fn recvPacket(channel_owner: anytype, out: []u8) !?usize {
    if (channel_owner.proxy_assoc) |*assoc| {
        return assoc.recvPayloadNoWait(out) catch |err| {
            if (socks5.isDiscardableUdpError(err)) return null;
            return err;
        };
    }
    return compat_net.recv(channel_owner.socket, out, 0) catch |err| {
        if (err == error.MessageTooLarge) return null;
        return err;
    };
}

/// One owner drive shares its packet budget across streams, control and retained output.
pub const IoTurn = struct {
    pub const SEND_PACKET_BUDGET: usize = 64;
    pub const RECV_PACKET_BUDGET: usize = 32;
    remaining: usize = SEND_PACKET_BUDGET,
    send_pending: bool = false,
    read_pending: bool = false,
    write_blocked: bool = false,

    pub fn begin(self: *IoTurn) bool {
        const send_pending = self.send_pending;
        self.* = .{};
        return send_pending;
    }

    pub fn canSend(self: *IoTurn) bool {
        if (self.write_blocked) return false;
        if (self.remaining != 0) return true;
        self.send_pending = true;
        return false;
    }

    pub fn canReceive(self: *IoTurn, consumed: usize) bool {
        if (consumed < RECV_PACKET_BUDGET) return true;
        self.read_pending = true;
        return false;
    }

    pub fn needsTurn(self: *const IoTurn, retained: bool) bool {
        return self.read_pending or (self.send_pending and !retained);
    }
};

pub const PendingPacket = struct {
    bytes: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined,
    len: usize = 0,
};

/// The connection retains an unsent datagram; callers must flush it before generating another.
pub fn sendPacket(channel_owner: anytype, conn: *ngtcp2.Connection, packet: []const u8, ts: ngtcp2.c.ngtcp2_tstamp) !bool {
    std.debug.assert(channel_owner.pending_packet.len == 0);
    std.debug.assert(packet.len <= channel_owner.pending_packet.bytes.len);
    std.debug.assert(channel_owner.io_turn.remaining != 0);
    channel_owner.io_turn.remaining -= 1;
    const sent = try sendDatagram(channel_owner, packet);
    channel_owner.io_turn.write_blocked = !sent;
    if (!sent) {
        @memcpy(channel_owner.pending_packet.bytes[0..packet.len], packet);
        channel_owner.pending_packet.len = packet.len;
    }
    ngtcp2.conn_update_pkt_tx_time(conn, ts);
    return sent;
}

/// Returns false while the retained datagram still waits for socket writability.
pub fn flushBlockedPacket(channel_owner: anytype, conn: *ngtcp2.Connection) !bool {
    const len = channel_owner.pending_packet.len;
    if (len == 0) return true;
    if (!channel_owner.io_turn.canSend()) return false;
    channel_owner.io_turn.remaining -= 1;
    if (!try sendDatagram(channel_owner, channel_owner.pending_packet.bytes[0..len])) {
        channel_owner.io_turn.write_blocked = true;
        return false;
    }
    channel_owner.pending_packet.len = 0;
    ngtcp2.conn_update_pkt_tx_time(conn, ngtcp2.timestamp());
    return true;
}

pub fn flushPendingPackets(owner: anytype, conn: *ngtcp2.Connection) !void {
    if (!try flushBlockedPacket(owner, conn)) return;
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;

    while (owner.io_turn.canSend()) {
        const ts = ngtcp2.timestamp();
        var path = owner.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);

        const nwrite = ngtcp2.conn_write_pkt(conn, &path, &pi, &buf, buf.len, ts);
        if (nwrite == 0) break;
        if (nwrite < 0) {
            if (nwrite == ngtcp2.c.NGTCP2_ERR_NOBUF) break;
            return owner.callback_error orelse platform.bindings.protocol_error.fromCode(.quic, nwrite, error.WritePacketFailed);
        }

        if (!try sendPacket(owner, conn, buf[0..@intCast(nwrite)], ts)) break;
    }
}

fn sendDatagram(channel_owner: anytype, packet: []const u8) !bool {
    while (true) {
        if (channel_owner.proxy_assoc) |*assoc| {
            assoc.sendPayloadNoWait(packet) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => return false,
                else => return err,
            };
        } else {
            const sent = compat_net.sendmsgConnected(channel_owner.socket, packet, 0) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => return false,
                else => return err,
            };
            if (sent != packet.len) return error.ShortWrite;
        }
        return true;
    }
}

pub fn open(
    allocator: std.mem.Allocator,
    remote_addr: dns_resolve.Address,
    proxy_opt: ?socks5.ProxyConfig,
    proxy_addr_opt: ?dns_resolve.Address,
    timeout_ms: u32,
) !Channel {
    var channel: Channel = if (proxy_opt) |proxy| blk: {
        const assoc = if (proxy_addr_opt) |proxy_addr|
            try socks5.beginUdpAssociateResolved(allocator, proxy, proxy_addr, remote_addr, timeout_ms)
        else
            try socks5.beginUdpAssociate(allocator, proxy, remote_addr, timeout_ms);
        break :blk .{
            .socket = assoc.udp_fd,
            .proxy_assoc = assoc,
            .local_addr = undefined,
        };
    } else blk: {
        const fd = try compat_socket.socketNonBlockingCloseOnExec(
            remote_addr.family(),
            compat_socket.SOCK.DGRAM,
            compat_socket.IPPROTO.UDP,
        );
        break :blk .{
            .socket = fd,
            .proxy_assoc = null,
            .local_addr = undefined,
        };
    };
    errdefer channel.deinit();

    const local_family = if (channel.proxy_assoc) |assoc| assoc.relay_addr.family() else remote_addr.family();
    var local_addr = try dns_resolve.Address.wildcardForFamily(local_family);
    local_addr.len = try dns_resolve.Address.normalizedSockLenForFamily(local_family);

    if (channel.proxy_assoc == null) {
        try compat_socket.bind(channel.socket, local_addr.sockaddrConst(), local_addr.getOsSockLen());
        try compat_socket.connect(channel.socket, remote_addr.sockaddrConst(), remote_addr.getOsSockLen());
    }

    try compat_socket.getsockname(channel.socket, local_addr.sockaddrMut(), &local_addr.len);
    channel.local_addr = local_addr;
    return channel;
}
