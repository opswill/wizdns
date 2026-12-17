// DoH3 connection flush and HTTP/3 frame write helpers.

const platform = @import("../../../platform/mod.zig");
const quic_runtime = @import("../../../transport/quic/runtime.zig");

const ngtcp2 = platform.bindings.quic;
const nghttp3 = platform.bindings.http3;

fn writeHttp3Frames(conn: anytype, comptime scope: []const u8, remaining: *usize) !void {
    if (conn.closed or conn.pending_packet.hasPending()) return;
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;

    packets: while (remaining.* != 0) {
        const ts = ngtcp2.timestamp();
        try conn.handleExpiry(ts);
        if (conn.closed) return;
        var path = conn.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);
        var coalescing = false;

        packet_fill: while (true) {
            var vec: [16]nghttp3.Vec = undefined;
            var stream_id: i64 = -1;
            var fin: c_int = 0;
            var veccnt: isize = 0;
            var h3_has_data = false;

            // Only pull HTTP/3 stream data when QUIC connection-level MAX_DATA credit is available;
            // otherwise calling block_stream on STREAM_DATA_BLOCKED deadlocks because MAX_DATA does not
            // fire extend_max_stream_data.
            if (ngtcp2.c.ngtcp2_conn_get_max_data_left2(conn.conn) != 0) {
                veccnt = nghttp3.conn_writev_stream(conn.h3, &stream_id, &fin, &vec, vec.len);
                if (veccnt < 0) {
                    return http3Failure(conn, veccnt, error.Http3WriteFailed);
                } else if (veccnt > 0) {
                    h3_has_data = true;
                } else if (fin != 0 and stream_id != -1) {
                    h3_has_data = true;
                }
            }

            if (!h3_has_data and !coalescing) break :packets;
            coalescing = true;

            var ngtcp2_vec: [16]ngtcp2.Vec = undefined;
            const vec_count: usize = @intCast(veccnt);
            for (0..vec_count) |i| {
                ngtcp2_vec[i].base = vec[i].base;
                ngtcp2_vec[i].len = vec[i].len;
            }

            var ndatalen: isize = 0;
            const flags: u32 = if (!h3_has_data)
                0
            else
                ngtcp2.c.NGTCP2_WRITE_STREAM_FLAG_MORE | (if (fin != 0) ngtcp2.c.NGTCP2_WRITE_STREAM_FLAG_FIN else 0);

            const nwrite = ngtcp2.conn_writev_stream(
                conn.conn,
                &path,
                &pi,
                &buf,
                buf.len,
                &ndatalen,
                flags,
                stream_id,
                @as([*]const ngtcp2.Vec, &ngtcp2_vec),
                vec_count,
                ts,
            );

            if (nwrite < 0 and nwrite != ngtcp2.c.NGTCP2_ERR_WRITE_MORE) {
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                    nghttp3.conn_block_stream(conn.h3, stream_id);
                    continue :packet_fill;
                }
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_SHUT_WR or nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND) {
                    nghttp3.conn_shutdown_stream_write(conn.h3, stream_id);
                    continue :packet_fill;
                }
                conn.close_error = conn.close_error orelse quic_runtime.transportCloseError(conn.conn, nwrite);
                return platform.bindings.protocol_error.fromCode(.quic, nwrite, error.Ngtcp2WriteFailed);
            }

            // Leave the pacing deadline for the next stream write.
            if (nwrite == 0) return;

            if (ndatalen >= 0) {
                const rv = nghttp3.conn_add_write_offset(conn.h3, stream_id, @intCast(ndatalen));
                if (rv != 0) return http3Failure(conn, rv, error.AddWriteOffsetFailed);
            }
            if (nwrite == ngtcp2.c.NGTCP2_ERR_WRITE_MORE) continue :packet_fill;

            const packet = buf[0..@intCast(nwrite)];
            if (!try quic_runtime.sendPacket(conn, &path, packet, ts, remaining)) return;
            break :packet_fill;
        }
    }

    _ = try quic_runtime.flushPacketsOnly(conn, scope, "DoH3", remaining);
}

pub fn flush(conn: anytype, comptime scope: []const u8, remaining: *usize) !void {
    try conn.maybeSetupHttp3();
    try writeHttp3Frames(conn, scope, remaining);
    if (conn.closed) return;
    if (!conn.pending_packet.hasPending() and !conn.h3_setup_done and ngtcp2.conn_get_handshake_completed(conn.conn)) {
        try conn.maybeSetupHttp3();
        try writeHttp3Frames(conn, scope, remaining);
    }
}

fn http3Failure(conn: anytype, code: isize, failure: anyerror) anyerror {
    var close_error: ngtcp2.c.ngtcp2_ccerr = undefined;
    ngtcp2.c.ngtcp2_ccerr_set_application_error(&close_error, nghttp3.err_infer_quic_app_error_code(@intCast(code)), null, 0);
    conn.close_error = conn.close_error orelse close_error;
    return platform.bindings.protocol_error.fromCode(.http3, code, failure);
}
