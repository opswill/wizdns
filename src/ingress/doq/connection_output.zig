// DoQ connection pending-output queue and QUIC flush helpers.

const platform = @import("../../platform/mod.zig");
const quic_runtime = @import("../../transport/quic/runtime.zig");

const ngtcp2 = platform.bindings.quic;

pub fn queueResponseBody(conn: anytype, st: anytype, body: anytype) !void {
    if (st.responded) {
        body.deinit();
        return;
    }

    try st.setResponseBody(body);
    queuePendingOutput(conn, st);
    st.responded = true;
}

pub fn queuePendingOutput(conn: anytype, st: anytype) void {
    if (st.output_queued or !st.out_ready) return;
    conn.pending_output.push(st);
    st.output_queued = true;
}

pub fn forgetPendingOutput(conn: anytype, st: anytype) void {
    if (!st.output_queued) return;
    st.output_queued = false;
    conn.pending_output.remove(st);
}

pub fn flush(conn: anytype, comptime scope: []const u8, packet_remaining: *usize) !void {
    var round_budget = conn.pending_output.len;
    while (round_budget != 0 and packet_remaining.* != 0) : (round_budget -= 1) {
        const st = conn.pending_output.pop() orelse break;
        st.output_queued = false;
        if (!st.responded) continue;
        if (!st.out_ready) continue;
        const body = st.out_body.slice();
        const total_len = st.out_prefix_len + body.len;
        if (st.out_off >= total_len) continue;
        const stream_id = st.stream_id;
        var stream_closed = false;
        var blocked = false;

        var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;
        const ts = ngtcp2.timestamp();
        var path = conn.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);
        packet_fill: while (st.out_off < total_len and packet_remaining.* != 0) {
            try conn.handleExpiry(ts);
            if (conn.closed) return;

            var vec: [2]ngtcp2.Vec = undefined;
            var vec_count: usize = 0;

            if (st.out_off < st.out_prefix_len) {
                const prefix_remaining = st.out_prefix[st.out_off..st.out_prefix_len];
                vec[vec_count].base = @constCast(prefix_remaining.ptr);
                vec[vec_count].len = prefix_remaining.len;
                vec_count += 1;

                if (body.len > 0) {
                    vec[vec_count].base = @constCast(body.ptr);
                    vec[vec_count].len = body.len;
                    vec_count += 1;
                }
            } else {
                const body_off = st.out_off - st.out_prefix_len;
                const remaining = body[body_off..];
                vec[0].base = @constCast(remaining.ptr);
                vec[0].len = remaining.len;
                vec_count = 1;
            }

            var ndatalen: isize = 0;
            const nwrite = ngtcp2.conn_writev_stream(
                conn.conn,
                &path,
                &pi,
                &buf,
                buf.len,
                &ndatalen,
                // FIN applies only when ngtcp2 consumes the full offered response.
                ngtcp2.c.NGTCP2_WRITE_STREAM_FLAG_FIN,
                stream_id,
                &vec,
                vec_count,
                ts,
            );

            if (ndatalen > 0) st.out_off += @intCast(ndatalen);

            if (nwrite < 0) {
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND or
                    nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_SHUT_WR)
                {
                    stream_closed = true;
                    break :packet_fill;
                }
                if (nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_DATA_BLOCKED or
                    nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_LIMIT or
                    nwrite == ngtcp2.c.NGTCP2_ERR_STREAM_ID_BLOCKED or
                    nwrite == ngtcp2.c.NGTCP2_ERR_NOBUF)
                {
                    break :packet_fill;
                }
                conn.close_error = conn.close_error orelse quic_runtime.transportCloseError(conn.conn, nwrite);
                return platform.bindings.protocol_error.fromCode(.quic, nwrite, error.Ngtcp2WriteFailed);
            }

            // A later control-only write could consume the pacing deadline without retrying the stream.
            if (nwrite == 0 or !try quic_runtime.sendPacket(conn, &path, buf[0..@intCast(nwrite)], ts, packet_remaining)) {
                blocked = true;
                break :packet_fill;
            }
        }

        if (stream_closed) {
            conn.removeStream(stream_id);
            continue;
        }

        if (st.close_pending and !st.processing and !st.out_ready) {
            conn.removeStream(st.stream_id);
            continue;
        }

        if (st.out_ready and st.out_off < total_len) {
            queuePendingOutput(conn, st);
        }
        if (blocked) return;
    }

    _ = try quic_runtime.flushPacketsOnly(conn, scope, "DoQ", packet_remaining);
}
