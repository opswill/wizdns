// DoH3 request end-stream validation and async query submission flow.

const logger = @import("../../../observability/logger.zig");
const request_execute = @import("../request/execute.zig");
const response_types = @import("../response/types.zig");

const platform = @import("../../../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn handleRequestEndStream(conn: anytype, stream_id: i64) !void {
            const st = try conn.ensureStreamState(stream_id);
            if (st.responded or st.processing) return;

            const request_id = st.request_id orelse blk: {
                var rid: [8]u8 = undefined;
                logger.generateRequestId(&rid);
                st.request_id = rid;
                break :blk rid;
            };

            conn.tryStartPendingJob() catch {
                const busy = response_types.busy();
                conn.sendErrorResponse(stream_id, st, busy.status, busy.bodySlice());
                return;
            };
            st.receiver = conn.result_ctx.results.reserveReceiver() catch {
                conn.finishPendingJob();
                conn.sendErrorResponse(stream_id, st, 503, "server busy");
                return;
            };
            st.processing = true;

            const submit_addr: dns_resolve.Address = .{ .storage = conn.remote_addr, .len = conn.remote_len };
            const cancel_flag = st.ensureCancelFlag() catch {
                abandonReceiver(conn, st);
                conn.finishPendingJob();
                st.processing = false;
                conn.sendErrorResponse(stream_id, st, 503, "server busy");
                return;
            };
            var inline_ctx = Ctx.InlineResultCtx{
                .conn = conn,
                .st = st,
                .request_id = request_id,
            };
            const result = request_execute.execute(.{
                .allocator = conn.allocator,
                .dispatcher = conn.dispatcher,
                .listener_name = conn.listener_name,
                .source_addr = submit_addr,
                .request_id = request_id,
                .request = .{
                    .protocol = .http3,
                    .method = st.method,
                    .path = st.pathSlice(),
                    .content_type = st.contentTypeSlice(),
                    .body = st.bodySlice(),
                },
                .cancel_flag = cancel_flag,
                .post_ownership = .borrowed,
                .get_decode_scratch = st.get_decode_inline[0..],
                .callback_context = @ptrCast(st),
                .upstream_completion_callback = Ctx.onUpstreamCompletion,
                .inline_callback_context = @ptrCast(&inline_ctx),
                .inline_result_callback = Ctx.onInlineResult,
            });

            switch (result) {
                .submitted => {
                    conn.stats.requests_total += 1;
                    if (inline_ctx.result) |inline_result| {
                        inline_ctx.result = null;
                        abandonReceiver(conn, st);
                        Ctx.applyInlineResult(inline_result);
                    }
                },
                .local_response => |response_in| {
                    var response = response_in;
                    defer response.deinit();
                    abandonReceiver(conn, st);
                    conn.finishPendingJob();
                    st.processing = false;
                    conn.sendErrorResponse(stream_id, st, response.status, response.bodySlice());
                    return;
                },
            }
        }
        fn abandonReceiver(conn: anytype, st: anytype) void {
            var receiver = st.receiver.?;
            st.receiver = null;
            const ticket = receiver.ticket;
            receiver.deinit();
            conn.result_ctx.results.abandon(ticket) catch platform.compat.process.terminateFailure();
        }
    };
}
