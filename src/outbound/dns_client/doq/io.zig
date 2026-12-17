// QUIC packet and stream I/O helpers for DoQ client.

const protocol_error = platform.bindings.protocol_error;
const platform = @import("../../../platform/mod.zig");
const quic_udp_channel = @import("../quic/udp_channel.zig");
const ngtcp2 = platform.bindings.quic;

pub fn flushPendingPackets(qconn: anytype) !void {
    if (!try quic_udp_channel.flushBlockedPacket(qconn, qconn.conn.?)) return;
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;

    while (qconn.io_turn.canSend()) {
        const ts = ngtcp2.timestamp();
        var path = qconn.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);

        const nwrite = ngtcp2.conn_write_pkt(qconn.conn.?, &path, &pi, &buf, buf.len, ts);
        if (nwrite == 0) break;
        if (nwrite < 0) {
            if (nwrite == ngtcp2.c.NGTCP2_ERR_NOBUF) break;
            return qconn.callback_error orelse protocol_error.fromCode(.quic, nwrite, error.WritePacketFailed);
        }

        if (!try quic_udp_channel.sendPacket(qconn, qconn.conn.?, buf[0..@intCast(nwrite)], ts)) break;
    }
}

pub fn sendStreamData(qconn: anytype, ctx: anytype) !void {
    if (!try quic_udp_channel.flushBlockedPacket(qconn, qconn.conn.?)) return;
    var offset = ctx.request_offset;
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;

    while (offset < ctx.request_data.len and qconn.io_turn.canSend()) {
        const ts = ngtcp2.timestamp();
        var path = qconn.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);
        var sent_packet = false;
        packet_fill: {
            var vec: [1]ngtcp2.Vec = undefined;
            const remaining = ctx.request_data.len - offset;
            vec[0].base = @constCast(ctx.request_data[offset..].ptr);
            vec[0].len = remaining;

            var ndatalen: isize = 0;
            const nwrite = ngtcp2.conn_writev_stream(
                qconn.conn.?,
                &path,
                &pi,
                &buf,
                buf.len,
                &ndatalen,
                ngtcp2.c.NGTCP2_WRITE_STREAM_FLAG_FIN,
                ctx.stream_id,
                &vec,
                1,
                ts,
            );

            if (ndatalen > 0) {
                offset += @intCast(ndatalen);
                ctx.request_offset = offset;
            }

            if (nwrite < 0) {
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_SHUT_WR or
                    nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND)
                {
                    return error.StreamClosed;
                }
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_DATA_BLOCKED or
                    nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_LIMIT or
                    nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_ID_BLOCKED or
                    nwrite == ngtcp2.c.NGTCP2_ERR_NOBUF)
                {
                    break :packet_fill;
                }
                return qconn.callback_error orelse protocol_error.fromCode(.quic, nwrite, error.WriteStreamFailed);
            }

            if (nwrite > 0) {
                sent_packet = try quic_udp_channel.sendPacket(qconn, qconn.conn.?, buf[0..@intCast(nwrite)], ts);
            }
            break :packet_fill;
        }

        if (!sent_packet) break;
    }
}
