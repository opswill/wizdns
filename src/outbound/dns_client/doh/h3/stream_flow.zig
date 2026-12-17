// DoH3 client pending/active stream lifecycle.

const protocol_error = @import("../../../../platform/mod.zig").bindings.protocol_error;
const ngtcp2 = @import("../../../../platform/mod.zig").bindings.quic;
const nghttp3 = @import("../../../../platform/mod.zig").bindings.http3;
const quic_runtime = @import("../../../../transport/quic/runtime.zig");
const doh3_io = @import("io.zig");
const doh3_request = @import("request.zig");

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn submitPendingStreams(client: anytype) !void {
            var wrote_frames = false;
            const h3conn = blk: {
                const conn = client.conn orelse return error.ProtocolHandlerNotInitialized;
                while (client.pending_streams.head) |ctx| {
                    if (ctx.canceled or ctx.failed != null) {
                        ctx.failed = ctx.failed orelse error.Timeout;
                        Ctx.markStreamReady(client, ctx);
                        client.schedule.remove(ctx);
                        _ = client.pending_streams.pop();
                        continue;
                    }
                    if (!conn.http3_ready) break;
                    const h3_conn = conn.nghttp3_conn orelse return error.ProtocolHandlerNotInitialized;
                    var stream_id: i64 = -1;
                    const open_rv = ngtcp2.conn_open_bidi_stream(conn.ngtcp2_conn.?, &stream_id, ctx);
                    if (open_rv != 0) {
                        if (open_rv == ngtcp2.c.NGTCP2_ERR_STREAM_ID_BLOCKED or open_rv == ngtcp2.c.NGTCP2_ERR_STREAM_LIMIT) break;
                        return protocol_error.fromCode(.quic, open_rv, error.OpenRequestStreamFailed);
                    }

                    ctx.stream_id = stream_id;
                    ctx.request_committed_offset = 0;

                    const submit_rv = doh3_request.submitRequest(h3_conn, ctx);
                    if (submit_rv != 0) return protocol_error.fromCode(.http3, submit_rv, error.SubmitRequestFailed);

                    ctx.active = true;
                    client.active_streams.push(ctx);
                    client.objects.bindObject(client, ctx.stream_id, ctx);
                    if (ctx.request_committed_offset < ctx.request_data.len) Ctx.markStreamWritePending(client, ctx);
                    wrote_frames = true;
                    _ = client.pending_streams.pop();
                }
                break :blk conn;
            };

            if (wrote_frames) try doh3_io.writeHttp3Frames(h3conn);
        }

        fn stopStream(client: anytype, ctx: anytype) !void {
            if (client.conn) |conn| {
                if (ctx.stream_id >= 0) {
                    if (conn.nghttp3_conn) |h3_conn| {
                        quic_runtime.checkStreamOperationResult(
                            nghttp3.conn_shutdown_stream_read(h3_conn, ctx.stream_id),
                            .http3,
                        ) catch |err| return conn.callback_error orelse err;
                        nghttp3.conn_shutdown_stream_write(h3_conn, ctx.stream_id);
                        quic_runtime.checkStreamOperationResult(
                            nghttp3.conn_close_stream(h3_conn, ctx.stream_id, nghttp3.c.NGHTTP3_H3_REQUEST_CANCELLED),
                            .http3,
                        ) catch |err| return conn.callback_error orelse err;
                    }
                    quic_runtime.checkStreamOperationResult(
                        ngtcp2.conn_shutdown_stream_write(conn.ngtcp2_conn.?, 0, ctx.stream_id, nghttp3.c.NGHTTP3_H3_REQUEST_CANCELLED),
                        .quic,
                    ) catch |err| return conn.callback_error orelse err;
                    quic_runtime.checkStreamOperationResult(
                        ngtcp2.conn_shutdown_stream_read(conn.ngtcp2_conn.?, 0, ctx.stream_id, nghttp3.c.NGHTTP3_H3_REQUEST_CANCELLED),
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
                if (ctx.response_complete and !ctx.canceled and ctx.failed == null and ctx.http_status != 200) ctx.failed = error.HttpError;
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
                client.objects.unbindObject(client, ctx.stream_id);
                client.active_streams.remove(ctx);
                ctx.active = false;
                if (ctx.response_consumed) client.releaseRetainedStream(ctx);
            }
            return canceled_any;
        }
    };
}
