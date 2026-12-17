// DoQ client pending/active stream lifecycle.

const protocol_error = @import("../../../platform/mod.zig").bindings.protocol_error;
const ngtcp2 = @import("../../../platform/mod.zig").bindings.quic;
const quic_runtime = @import("../../../transport/quic/runtime.zig");
const doq_wire = @import("../../../wire/mod.zig").doq;
const write_queue = @import("write_queue.zig");

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn submitPendingStreams(client: anytype) !void {
            var sending: write_queue.Snapshot = .{};
            defer sending.clear();
            const qconn = blk: {
                const conn = client.conn orelse return error.ProtocolHandlerNotInitialized;
                while (client.pending_streams.head) |ctx| {
                    if (ctx.canceled or ctx.failed != null) {
                        ctx.failed = ctx.failed orelse error.Timeout;
                        Ctx.markStreamReady(client, ctx);
                        client.schedule.remove(ctx);
                        _ = client.pending_streams.pop();
                        continue;
                    }
                    if (!conn.handshake_complete) break;

                    // Prepare the active owner before ngtcp2 starts borrowing this context.

                    var stream_id: i64 = -1;
                    const rv = ngtcp2.conn_open_bidi_stream(conn.conn.?, &stream_id, ctx);
                    if (rv != 0) {
                        if (rv == ngtcp2.c.NGTCP2_ERR_STREAM_ID_BLOCKED or rv == ngtcp2.c.NGTCP2_ERR_STREAM_LIMIT) break;
                        return protocol_error.fromCode(.quic, rv, error.OpenStreamFailed);
                    }

                    ctx.stream_id = stream_id;
                    ctx.request_offset = 0;
                    ctx.active = true;
                    client.active_streams.push(ctx);
                    sending.append(ctx);
                    _ = client.pending_streams.pop();
                }

                break :blk conn;
            };

            try write_queue.send(client, qconn, &sending);
        }

        fn stopStream(client: anytype, ctx: anytype) !void {
            if (client.conn) |conn| {
                if (ctx.stream_id >= 0) {
                    quic_runtime.checkStreamOperationResult(
                        ngtcp2.conn_shutdown_stream_write(conn.conn.?, 0, ctx.stream_id, doq_wire.REQUEST_CANCELLED),
                        .quic,
                    ) catch |err| return conn.callback_error orelse err;
                    quic_runtime.checkStreamOperationResult(
                        ngtcp2.conn_shutdown_stream_read(conn.conn.?, 0, ctx.stream_id, doq_wire.REQUEST_CANCELLED),
                        .quic,
                    ) catch |err| return conn.callback_error orelse err;
                }
            }
        }

        pub fn processChangedStreams(client: anytype) !bool {
            var canceled_any = false;
            while (client.schedule.pop()) |ctx| {
                if (!ctx.active) continue;
                if (!ctx.response_complete and ctx.failed == null and !ctx.canceled) continue;
                if (ctx.canceled or ctx.failed != null) {
                    ctx.failed = ctx.failed orelse error.Timeout;
                    ctx.active = false;
                    try stopStream(client, ctx);
                    ctx.stream_closed = true;
                    canceled_any = true;
                }
                Ctx.clearStreamWritePending(client, ctx);
                client.schedule.remove(ctx);
                if (!ctx.response_consumed) Ctx.markStreamReady(client, ctx);
                if (!ctx.requestStorageCanBeReleased()) continue;
                Ctx.detachStreamUserData(client, ctx.stream_id);
                client.active_streams.remove(ctx);
                ctx.active = false;
                if (ctx.response_consumed) client.releaseRetainedStream(ctx);
            }
            return canceled_any;
        }
    };
}
