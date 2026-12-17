// DoH/2 client pending/active stream lifecycle.

const protocol_error = @import("../../../../platform/mod.zig").bindings.protocol_error;
const nghttp2 = @import("../../../../platform/mod.zig").bindings.http2;

pub fn pendingNeedsWritable(pending_count: usize, active_count: usize, stream_capacity: usize) bool {
    return pending_count != 0 and active_count < stream_capacity;
}

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn submitPendingStreams(client: anytype) !void {
            const stream_capacity = Ctx.outgoingStreamCapacity(client);
            var active_count = client.active_streams.len;

            while (client.pending_streams.head) |ctx| {
                if (ctx.canceled or ctx.failed != null) {
                    ctx.failed = ctx.failed orelse error.Timeout;
                    Ctx.markStreamReady(client, ctx);
                    client.schedule.remove(ctx);
                    _ = client.pending_streams.pop();
                    continue;
                }
                const session = client.session orelse return;
                if (active_count >= stream_capacity) return;

                const authority = client.authority;
                var headers = [_]nghttp2.nghttp2_nv{
                    Ctx.Callbacks.makeNvNoCopy(":method", "POST"),
                    Ctx.Callbacks.makeNvNoCopy(":scheme", "https"),
                    Ctx.Callbacks.makeNvNoCopy(":authority", authority),
                    Ctx.Callbacks.makeNvNoCopy(":path", client.path),
                    Ctx.Callbacks.makeNvNoCopy("content-type", "application/dns-message"),
                    Ctx.Callbacks.makeNvNoCopy("accept", "application/dns-message"),
                };

                var data_prd = nghttp2.nghttp2_data_provider2{
                    .source = .{ .ptr = null },
                    .read_callback = Ctx.Callbacks.dataSourceReadCallback,
                };

                // Keep nghttp2 stream_user_data null; callbacks resolve stream_id through the shared object pool
                // so ob_syn cancellation and late frames can never dereference a recycled StreamContext.
                const stream_id = nghttp2.nghttp2_submit_request2(
                    session,
                    null,
                    &headers,
                    headers.len,
                    &data_prd,
                    null,
                );
                if (stream_id < 0) return protocol_error.fromCode(.http2, stream_id, error.Nghttp2SubmitRequestFailed);

                ctx.stream_id = stream_id;
                ctx.request_offset = 0;
                ctx.active = true;
                client.active_streams.push(ctx);
                client.objects.bindObject(client, stream_id, ctx);
                active_count += 1;
                _ = client.pending_streams.pop();
            }
        }

        pub fn cancelCanceledStreams(client: anytype) !bool {
            var canceled_any = false;
            // Inspect only candidates; keep completion candidates queued for reapFinished.
            var remaining = client.schedule.changed_head;
            while (remaining) |ctx| {
                remaining = ctx.changed_next;
                if (!ctx.canceled or ctx.reaped) continue;
                if (client.session) |session| {
                    const result = nghttp2.nghttp2_submit_rst_stream(session, nghttp2.NGHTTP2_FLAG_NONE, ctx.stream_id, nghttp2.NGHTTP2_NO_ERROR);
                    if (result != 0) return protocol_error.fromCode(.http2, result, error.Nghttp2SubmitResetFailed);
                }
                ctx.failed = ctx.failed orelse error.Timeout;
                canceled_any = true;
            }
            return canceled_any;
        }
    };
}
