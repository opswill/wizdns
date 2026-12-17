// outbound/dns_client/doh/h3/io.zig - DoH3 QUIC packet and HTTP/3 frame I/O helpers

const protocol_error = platform.bindings.protocol_error;
const platform = @import("../../../../platform/mod.zig");
const quic_udp_channel = @import("../../quic/udp_channel.zig");

const ngtcp2 = platform.bindings.quic;
const nghttp3 = platform.bindings.http3;

pub fn flushPendingPackets(h3conn: anytype) !void {
    if (!try quic_udp_channel.flushBlockedPacket(h3conn, h3conn.ngtcp2_conn.?)) return;
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;

    while (h3conn.io_turn.canSend()) {
        const ts = ngtcp2.timestamp();
        var path = h3conn.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);

        const nwrite = ngtcp2.conn_write_pkt(h3conn.ngtcp2_conn.?, &path, &pi, &buf, buf.len, ts);
        if (nwrite == 0) break;
        if (nwrite < 0) {
            if (nwrite == ngtcp2.c.NGTCP2_ERR_NOBUF) break;
            return h3conn.callback_error orelse protocol_error.fromCode(.quic, nwrite, error.WritePacketFailed);
        }

        if (!try quic_udp_channel.sendPacket(h3conn, h3conn.ngtcp2_conn.?, buf[0..@intCast(nwrite)], ts)) break;
    }
}

pub fn setupHttp3(h3conn: anytype) !void {
    const h3 = h3conn.nghttp3_conn orelse return error.ProtocolHandlerNotInitialized;

    var rv = ngtcp2.conn_open_uni_stream(h3conn.ngtcp2_conn.?, &h3conn.control_stream_id, null);
    if (rv != 0) return h3conn.callback_error orelse protocol_error.fromCode(.quic, rv, error.OpenControlStreamFailed);

    rv = nghttp3.conn_bind_control_stream(h3, h3conn.control_stream_id);
    if (rv != 0) return h3conn.callback_error orelse protocol_error.fromCode(.http3, rv, error.BindControlStreamFailed);

    rv = ngtcp2.conn_open_uni_stream(h3conn.ngtcp2_conn.?, &h3conn.qpack_enc_stream_id, null);
    if (rv != 0) return h3conn.callback_error orelse protocol_error.fromCode(.quic, rv, error.OpenQpackEncStreamFailed);

    rv = ngtcp2.conn_open_uni_stream(h3conn.ngtcp2_conn.?, &h3conn.qpack_dec_stream_id, null);
    if (rv != 0) return h3conn.callback_error orelse protocol_error.fromCode(.quic, rv, error.OpenQpackDecStreamFailed);

    rv = nghttp3.conn_bind_qpack_streams(
        h3,
        h3conn.qpack_enc_stream_id,
        h3conn.qpack_dec_stream_id,
    );
    if (rv != 0) return h3conn.callback_error orelse protocol_error.fromCode(.http3, rv, error.BindQpackStreamsFailed);

    try writeHttp3Frames(h3conn);
}

pub fn writeHttp3Frames(h3conn: anytype) !void {
    if (!try quic_udp_channel.flushBlockedPacket(h3conn, h3conn.ngtcp2_conn.?)) return;
    const h3 = h3conn.nghttp3_conn orelse return error.ProtocolHandlerNotInitialized;
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;

    packets: while (h3conn.io_turn.canSend()) {
        const ts = ngtcp2.timestamp();
        var path = h3conn.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);
        var coalescing = false;
        packet_fill: while (true) {
            var vec: [8]nghttp3.Vec = undefined;
            var stream_id: i64 = -1;
            var fin: c_int = 0;
            var veccnt: isize = 0;
            if (ngtcp2.c.ngtcp2_conn_get_max_data_left2(h3conn.ngtcp2_conn.?) != 0) {
                veccnt = nghttp3.conn_writev_stream(h3, &stream_id, &fin, &vec, vec.len);
            }
            if (veccnt < 0) {
                return h3conn.callback_error orelse protocol_error.fromCode(.http3, veccnt, error.Http3WriteFailed);
            }
            const has_data = veccnt != 0 or (fin != 0 and stream_id != -1);
            if (!has_data and !coalescing) break :packets;
            coalescing = true;

            var ngtcp2_vec: [8]ngtcp2.Vec = undefined;
            var offered_bytes: usize = 0;
            var i: usize = 0;
            while (i < veccnt) : (i += 1) {
                ngtcp2_vec[i].base = vec[i].base;
                ngtcp2_vec[i].len = vec[i].len;
                offered_bytes += vec[i].len;
            }

            var ndatalen: isize = 0;
            const nwrite = ngtcp2.conn_writev_stream(
                h3conn.ngtcp2_conn.?,
                &path,
                &pi,
                &buf,
                buf.len,
                &ndatalen,
                if (has_data) ngtcp2.c.NGTCP2_WRITE_STREAM_FLAG_MORE | (if (fin != 0) ngtcp2.c.NGTCP2_WRITE_STREAM_FLAG_FIN else 0) else 0,
                stream_id,
                &ngtcp2_vec,
                @intCast(veccnt),
                ts,
            );

            if (nwrite < 0 and nwrite != ngtcp2.c.NGTCP2_ERR_WRITE_MORE) {
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                    nghttp3.conn_block_stream(h3, stream_id);
                    continue :packet_fill;
                }
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_SHUT_WR or
                    nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND)
                {
                    nghttp3.conn_shutdown_stream_write(h3, stream_id);
                    continue :packet_fill;
                }
                return h3conn.callback_error orelse protocol_error.fromCode(.quic, nwrite, error.Ngtcp2WriteFailed);
            }

            // Leave the pacing deadline for the next stream write.
            if (nwrite == 0) return;

            if (ndatalen >= 0) {
                const rv = nghttp3.conn_add_write_offset(h3, stream_id, @intCast(ndatalen));
                if (rv != 0) return h3conn.callback_error orelse protocol_error.fromCode(.http3, rv, error.AddWriteOffsetFailed);
                if (fin != 0 and @as(usize, @intCast(ndatalen)) == offered_bytes) h3conn.owner.noteStreamWriteFinished(h3conn, stream_id);
            }
            if (nwrite == ngtcp2.c.NGTCP2_ERR_WRITE_MORE) continue :packet_fill;

            if (!try quic_udp_channel.sendPacket(h3conn, h3conn.ngtcp2_conn.?, buf[0..@intCast(nwrite)], ts)) return;
            break :packet_fill;
        }
    }

    try flushPendingPackets(h3conn);
}
