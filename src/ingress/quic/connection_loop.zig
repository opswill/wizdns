// Shared QUIC listener packet ingress and dirty connection flushing.

const metrics_lib = @import("../../observability/metrics.zig");
const metrics_registry = @import("../../observability/metrics_registry.zig");
const logger = @import("../../observability/logger.zig");
const listener_utils = @import("../../runtime/listener/mod.zig");
const quic_runtime = @import("../../transport/quic/runtime.zig");
const platform = @import("../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;
const ngtcp2 = platform.bindings.quic;

pub fn markClosed(conn: anytype, reason: metrics_lib.ListenerCloseReason) void {
    const Conn = @TypeOf(conn.*);
    if (@hasDecl(Conn, "markClosedWithReason")) {
        conn.markClosedWithReason(reason);
    } else {
        conn.markClosed();
    }
}

pub fn requestFlush(conn: anytype) void {
    if ((conn.closed and !conn.pending_packet.hasPending()) or conn.dirty_queued) return;
    conn.dirty_conns.push(conn);
    conn.dirty_queued = true;
}

pub fn PacketIngress(
    comptime Connection: type,
    comptime LoopCtx: type,
    comptime Connections: type,
    comptime scope: []const u8,
    comptime protocol: []const u8,
    comptime new_connection_fn: anytype,
) type {
    return struct {
        pub fn processInboundPacket(
            ctx: *const LoopCtx,
            conns: *Connections,
            route: @import("connection_routes.zig").Lease,
            active_conn_count: *usize,
            peer_storage: compat_socket.sockaddr_storage,
            peer_len: compat_socket.socklen_t,
            buf: []const u8,
        ) void {
            var conn_ptr: ?*Connection = null;
            const resolution = conns.resolve(route) orelse return;
            switch (resolution) {
                .live => |connection| conn_ptr = connection,
                .pending => {},
                .retiring => return,
            }
            var pending_qualification = conn_ptr == null;
            defer if (pending_qualification) conns.routes.release(route) catch platform.compat.process.terminateFailure();
            if (pending_qualification) {
                var hd: ngtcp2.c.ngtcp2_pkt_hd = undefined;
                if (ngtcp2.c.ngtcp2_accept(&hd, buf.ptr, buf.len) != 0 or hd.type != ngtcp2.c.NGTCP2_PKT_INITIAL) return;
                const retry: ?quic_runtime.ValidatedRetry = if (hd.tokenlen != 0)
                    quic_runtime.verifyRetryToken(&ctx.retry_secret, conns.routes.owners.len, hd.token[0..hd.tokenlen], &peer_storage, peer_len, hd.version, hd.dcid, ngtcp2.timestamp()) catch return
                else
                    null;
                if (retry) |validated| {
                    if (validated.owner != conns.id) return;
                }
                const c = new_connection_fn(ctx, conns, route, peer_storage, peer_len, hd.dcid, hd.scid, retry) catch return;
                pending_qualification = false;
                conns.routes.commit(route, c, quic_runtime.CidKey.fromCid(c.server_scid)) catch {
                    markClosed(c, .internal_error);
                    c.deinit();
                    return;
                };
                c.retirement_queue = ctx.retirements;
                active_conn_count.* += 1;
                ctx.runtime.syncActiveUnits(ctx.runtime.connections.active.load(.acquire));
                ctx.stats.accepted += 1;
                ctx.stats.live_peak = @max(ctx.stats.live_peak, active_conn_count.*);
                if (metrics_registry.metricsCollector()) |collector| collector.noteConnectionAccepted(ctx.listener_name);
                conn_ptr = c;
            }

            const c = conn_ptr.?;
            if (c.closed) return;
            var path = c.path_storage.path;
            path.remote.addr = @ptrCast(@constCast(&peer_storage));
            path.remote.addrlen = @intCast(peer_len);
            var pi: ngtcp2.PacketInfo = undefined;
            @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);
            const ts = ngtcp2.timestamp();

            const rv = ngtcp2.conn_read_pkt(c.conn, &path, &pi, buf.ptr, buf.len, ts);
            if (rv == ngtcp2.c.NGTCP2_ERR_RETRY) {
                sendRetryIfInitial(ctx.sender, route, &ctx.retry_secret, peer_storage, peer_len, buf);
                markClosed(c, .completed);
                return;
            }
            if (rv < 0) {
                if (rv == ngtcp2.c.NGTCP2_ERR_DISCARD_PKT) {
                    // expected
                } else if (rv == ngtcp2.c.NGTCP2_ERR_CLOSING or rv == ngtcp2.c.NGTCP2_ERR_DRAINING) {
                    markClosed(c, .peer_eof);
                } else {
                    if (rv == ngtcp2.c.NGTCP2_ERR_DROP_CONN) {
                        logTlsFailureIfPresent(c, peer_storage, peer_len);
                        markClosed(c, .protocol_error);
                    } else {
                        const close_error = quic_runtime.transportCloseError(c.conn, rv);
                        closeConnection(c, c.close_error orelse close_error) catch |err| {
                            logger.warn(scope, "关闭包生成失败: protocol={s} error={s}", .{ protocol, @errorName(err) });
                        };
                    }
                }
            }

            c.requestFlush();
        }

        fn logTlsFailureIfPresent(conn: *Connection, peer_storage: compat_socket.sockaddr_storage, peer_len: compat_socket.socklen_t) void {
            const tls_err = ngtcp2.c.ngtcp2_conn_get_tls_error2(conn.conn);
            const tls_alert = ngtcp2.c.ngtcp2_conn_get_tls_alert2(conn.conn);
            if (tls_err == 0 and tls_alert == 0) return;

            if (!logger.wouldLog(.warn)) return;
            const peer_addr: dns_resolve.Address = .{ .storage = peer_storage, .len = peer_len };
            var peer_addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
            const peer_addr_str = listener_utils.peer_log.formatAddressText(&peer_addr_buf, &peer_addr);
            logger.warn(scope, "TLS 失败: protocol={s} peer={s} tls_error={d} tls_alert={d}", .{ protocol, peer_addr_str, tls_err, tls_alert });
        }
    };
}

pub fn deinitConnection(conn: anytype) void {
    if (metrics_registry.metricsCollector()) |collector| {
        const reason: metrics_lib.ListenerCloseReason = if (@hasField(@TypeOf(conn.*), "close_reason")) conn.close_reason else .other;
        collector.noteConnectionClosed(conn.listener_name, reason);
    }
    conn.deinit();
}

/// Generate the terminal packet after native callbacks return; retain it until the socket owner accepts it.
pub fn closeConnection(conn: anytype, close_error: ngtcp2.c.ngtcp2_ccerr) !void {
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;
    var path = conn.path_storage.path;
    var pi: ngtcp2.PacketInfo = undefined;
    @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);
    const size = ngtcp2.c.ngtcp2_conn_write_connection_close(conn.conn, &path, &pi, &buf, buf.len, &close_error, ngtcp2.timestamp());
    markClosed(conn, .protocol_error);
    if (size < 0) return error.WriteCloseFailed;
    if (size == 0) return;
    try conn.pending_packet.store(&path, buf[0..@intCast(size)]);
    conn.requestFlush();
}

fn flushOpen(comptime scope: []const u8, comptime write: anytype, conn: anytype) !void {
    var remaining = quic_runtime.SEND_PACKET_BUDGET;
    try conn.handleExpiry(ngtcp2.timestamp());
    if (conn.closed or !try quic_runtime.flushBlockedPacket(conn, &remaining)) return;
    try write(conn, scope, &remaining);
    if (remaining == 0 and !conn.pending_packet.hasPending()) conn.requestFlush();
}

pub fn flushConnection(comptime scope: []const u8, comptime protocol: []const u8, comptime write: anytype, conn: anytype) void {
    if (conn.closed) {
        if (conn.pending_packet.hasPending()) _ = conn.pending_packet.send(conn.sender, conn.route) catch |err| {
            logger.warn(scope, "关闭包发送失败: protocol={s} error={s}", .{ protocol, @errorName(err) });
            conn.pending_packet = .{};
            return;
        };
        return;
    }
    flushOpen(scope, write, conn) catch |err| {
        logger.warn(scope, "flush 失败: protocol={s} action=close_connection error={s}", .{ protocol, @errorName(err) });
        conn.close_error = conn.close_error orelse quic_runtime.transportCloseError(conn.conn, ngtcp2.c.NGTCP2_ERR_INTERNAL);
        closeConnection(conn, conn.close_error.?) catch |close_err| {
            logger.warn(scope, "关闭包生成失败: protocol={s} error={s}", .{ protocol, @errorName(close_err) });
        };
    };
}

fn sendRetryIfInitial(
    sender: anytype,
    route: @import("connection_routes.zig").Lease,
    secret: *const [32]u8,
    peer_storage: compat_socket.sockaddr_storage,
    peer_len: compat_socket.socklen_t,
    buf: []const u8,
) void {
    var hd: ngtcp2.c.ngtcp2_pkt_hd = undefined;
    if (ngtcp2.c.ngtcp2_pkt_decode_hd_long(&hd, buf.ptr, buf.len) >= 0 and hd.type == ngtcp2.c.NGTCP2_PKT_INITIAL) {
        var out: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;
        const packet = quic_runtime.writeRetry(secret, route.owner, &out, &peer_storage, peer_len, hd.version, hd.scid, hd.dcid) catch return;
        _ = sender.send(route, &peer_storage, peer_len, packet) catch {};
    }
}
