// Datagram socket setup and receive helpers.

const std = @import("std");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");

const compat_net = platform.compat.net;
const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;
/// Per-turn receive attempts; discarded packets and interrupted calls also consume budget.
pub const RECEIVE_BUDGET: usize = 64;
const SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Socket-owner only; flush the receive turn before stopping or destroying targets.
pub const ReceiveNotifications = struct {
    const Loop = @import("../owner_loop.zig").OwnerLoop(platform.compat.events.Backend, void);
    pub const Target = struct {
        queue: *ReceiveNotifications,
        waker: *Loop,
        link: @import("../intrusive_list.zig").Link(@This()) = .{},
        queued: bool = false,

        pub fn wake(self: *@This()) !void {
            if (self.queued) return;
            self.queued = true;
            self.queue.pending.push(self);
        }
    };
    pending: @import("../intrusive_list.zig").List(Target, "link") = .{},

    pub fn flush(self: *ReceiveNotifications) void {
        while (self.pending.pop()) |target| {
            target.queued = false;
            target.waker.wake() catch platform.compat.process.terminateFailure();
        }
    }
};

fn configureSocketBuffer(
    sock: compat_socket.socket_t,
    scope: []const u8,
    protocol_label: []const u8,
    direction_label: []const u8,
    comptime set_fn: fn (compat_socket.socket_t, usize) anyerror!void,
    comptime get_fn: fn (compat_socket.socket_t) anyerror!usize,
) void {
    set_fn(sock, SOCKET_BUFFER_BYTES) catch |err| {
        logger.warn(scope, "设置{s}缓冲区失败: protocol={s} error={s}", .{ direction_label, protocol_label, @errorName(err) });
        return;
    };
    if (get_fn(sock)) |actual| {
        if (actual < SOCKET_BUFFER_BYTES / 2) {
            logger.warn(scope, "{s}缓冲区低于目标值（可能受系统上限截断，建议调大系统{s}缓冲上限）: protocol={s} requested={d} actual={d}", .{ direction_label, direction_label, protocol_label, SOCKET_BUFFER_BYTES, actual });
        }
    } else |_| {}
}

pub fn configureBoundDatagramSocket(
    sock: compat_socket.socket_t,
    addr: dns_resolve.Address,
    scope: []const u8,
    protocol_label: []const u8,
) !void {
    _ = try configureBoundDatagramSocketWithReusePort(sock, addr, scope, protocol_label);
}

/// Configure and bind a datagram socket, returning whether SO_REUSEPORT was enabled.
pub fn configureBoundDatagramSocketWithReusePort(
    sock: compat_socket.socket_t,
    addr: dns_resolve.Address,
    scope: []const u8,
    protocol_label: []const u8,
) !bool {
    try compat_socket.setNonBlocking(sock, true);

    var reuse: i32 = 1;
    try compat_socket.setsockopt(sock, compat_socket.SOL.SOCKET, compat_socket.SO.REUSEADDR, std.mem.asBytes(&reuse));
    const reuseport_probe = compat_socket.enableReusePort(sock);
    switch (reuseport_probe) {
        .enabled => logger.debug(scope, "启用 SO_REUSEPORT: protocol={s}", .{protocol_label}),
        .unsupported => logger.debug(scope, "SO_REUSEPORT 不可用: protocol={s}", .{protocol_label}),
        .failed => logger.debug(scope, "启用 SO_REUSEPORT 失败: protocol={s}", .{protocol_label}),
    }
    configureSocketBuffer(sock, scope, protocol_label, "接收", compat_socket.setRecvBufferBytes, compat_socket.getRecvBufferBytes);
    configureSocketBuffer(sock, scope, protocol_label, "发送", compat_socket.setSendBufferBytes, compat_socket.getSendBufferBytes);
    try compat_socket.bind(sock, addr.sockaddrConst(), addr.getOsSockLen());
    return reuseport_probe == .enabled;
}

/// True retains local read work after budget exhaustion; false waits for readiness.
pub fn drainReadableSocket(sock: compat_socket.socket_t, recv_buf: []u8, ctx: anytype, comptime handle_packet_fn: anytype) bool {
    for (0..RECEIVE_BUDGET) |_| {
        var peer_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
        var peer_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
        const result = compat_net.recvmsgFrom(sock, recv_buf, 0, @ptrCast(&peer_storage), &peer_len) catch |err| {
            if (err == error.WouldBlock) return false;
            if (err == error.Interrupted or err == error.MessageTooLarge or err == error.ConnectionReset) continue;
            return false;
        };
        if (result.len == 0 or result.truncated) continue;
        handle_packet_fn(ctx, peer_storage, peer_len, recv_buf[0..result.len]);
    }
    return true;
}

pub fn drainReadableSocketWithPool(
    comptime payload_field_name: []const u8,
    sock: compat_socket.socket_t,
    pool: anytype,
    fallback_buf: []u8,
    ctx: anytype,
    comptime handle_packet_fn: anytype,
) bool {
    var remaining = RECEIVE_BUDGET;
    while (remaining != 0) {
        var packets: [compat_net.max_mmsg_batch]@TypeOf(pool.acquire()) = undefined;
        var peers: [compat_net.max_mmsg_batch]compat_socket.sockaddr_storage = undefined;
        var peer_lens: [compat_net.max_mmsg_batch]compat_socket.socklen_t = undefined;
        var items: [compat_net.max_mmsg_batch]compat_net.RecvMsgBatchItem = undefined;

        var batch_len: usize = 0;
        while (batch_len < @min(items.len, remaining)) : (batch_len += 1) {
            const packet = pool.acquire();
            if (packet == null and batch_len != 0) break;

            packets[batch_len] = packet;
            peer_lens[batch_len] = @sizeOf(compat_socket.sockaddr_storage);
            const recv_buf = if (packet) |pkt| @field(pkt, payload_field_name)[0..] else fallback_buf;
            items[batch_len] = .{
                .buffer = recv_buf,
                .addr = @ptrCast(&peers[batch_len]),
                .addrlen = &peer_lens[batch_len],
            };
            if (packet == null) {
                batch_len += 1;
                break;
            }
        }
        if (batch_len == 0) return false;

        const count = compat_net.recvmmsgBatch(sock, items[0..batch_len], 0) catch |err| {
            for (packets[0..batch_len]) |packet| {
                if (packet) |pkt| pool.releaseLocal(pkt);
            }
            remaining -= 1;
            if (err == error.WouldBlock) return false;
            if (err == error.Interrupted or err == error.MessageTooLarge or err == error.ConnectionReset) continue;
            return false;
        };
        if (count == 0) {
            for (packets[0..batch_len]) |packet| {
                if (packet) |pkt| pool.releaseLocal(pkt);
            }
            return false;
        }
        remaining -= @max(count, 1);

        for (packets[count..batch_len]) |packet| {
            if (packet) |pkt| pool.releaseLocal(pkt);
        }

        for (items[0..count], 0..) |item, i| {
            if (item.len == 0 or item.truncated) {
                if (packets[i]) |pkt| pool.releaseLocal(pkt);
                continue;
            }
            if (packets[i] == null) _ = pool.dropped_count.fetchAdd(1, .monotonic);
            handle_packet_fn(ctx, packets[i], peers[i], peer_lens[i], item.len);
        }

        // On Linux non-blocking recvmmsg and POSIX/Windows fallbacks, a short batch
        // means the receive queue already hit WouldBlock; return immediately so we
        // reply without a redundant second recvmmsg or chasing trickling packets.
        if (count < batch_len) return false;
    }
    return true;
}
