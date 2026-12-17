// HTTP/2 DoH request validation and async query submission.

const request_execute = @import("../request/execute.zig");
const request_limits = @import("../request_limits.zig");
const response_types = @import("../response/types.zig");
const nghttp2 = @import("../../../platform/mod.zig").bindings.http2;
const platform = @import("../../../platform/mod.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const logger = @import("../../../observability/logger.zig");
const context_mod = @import("context.zig");
const stream_state = @import("stream_state.zig");

const dns_resolve = platform.compat.dns_resolve;
const ConnContext = context_mod.ConnContext;
const StreamState = stream_state.StreamState;

pub fn processRequest(
    comptime ConnectionState: type,
    comptime AsyncSubmitCtx: type,
    comptime submitErrorFn: anytype,
    ctx: *ConnContext,
    session: ?*nghttp2.nghttp2_session,
    state: *StreamState,
    scope: []const u8,
) ![8]u8 {
    const stream_id = state.stream_id;
    const request_id = state.ensureRequestId();
    const conn: *ConnectionState = @ptrCast(@alignCast(ctx.owner_conn));

    if (conn.owner_poller) |poller| {
        poller.runtime.tryAdmitInflightQuery() catch {
            const busy = response_types.busy();
            try submitErrorFn(ctx, session, stream_id, busy.status, busy.bodySlice());
            return request_id;
        };
        conn.request_count += 1;
        poller.stats.base.noteRequest();
    } else {
        return error.ConnectionClosed;
    }

    if (logger.wouldLog(.debug)) {
        const method = state.method orelse .other;
        const path = state.pathSlice() orelse "";
        const path_prefix = path[0..@min(path.len, request_limits.LOG_PATH_BYTES)];
        var peer_addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
        const peer_addr_str = runtime_common.peer_log.formatAddressText(&peer_addr_buf, &ctx.peer_addr);
        logger.debugWithId(
            scope,
            &request_id,
            "收到请求: protocol=http2 peer={s} stream_id={d} method={s} path_prefix={s} body_len={d}",
            .{ peer_addr_str, stream_id, method.asSlice(), path_prefix, state.bodySlice().len },
        );
    }

    ctx.query_ctx.async_state.addInflightRef();
    state.inflight_query = true;

    state.receiver = conn.owner_poller.?.results.reserveReceiver() catch {
        conn.owner_poller.?.runtime.runtime_metrics.noteAdmissionRejectedResultQueue();
        conn.finishInflightQuery();
        state.inflight_query = false;
        const busy = response_types.busy();
        try submitErrorFn(ctx, session, stream_id, busy.status, busy.bodySlice());
        return request_id;
    };

    const cancel_flag = state.ensureCancelFlag() catch |err| {
        abandonReceiver(state);
        conn.finishInflightQuery();
        state.inflight_query = false;
        return err;
    };
    var inline_ctx = AsyncSubmitCtx.InlineResultCtx{
        .conn = conn,
        .state = state,
        .request_id = request_id,
    };
    const result = request_execute.execute(.{
        .allocator = ctx.query_ctx.async_state.request_allocator,
        .dispatcher = ctx.query_ctx.dispatcher,
        .listener_name = ctx.query_ctx.listener_name,
        .source_addr = ctx.query_ctx.peer_addr,
        .request_id = request_id,
        .request = .{
            .protocol = .http2,
            .method = state.method,
            .path = state.pathSlice(),
            .content_type = state.contentTypeSlice(),
            .body = state.bodySlice(),
        },
        .cancel_flag = cancel_flag,
        .post_ownership = .borrowed,
        .get_decode_scratch = state.get_decode_inline[0..],
        .callback_context = @ptrCast(state),
        .upstream_completion_callback = AsyncSubmitCtx.onUpstreamCompletion,
        .inline_callback_context = @ptrCast(&inline_ctx),
        .inline_result_callback = AsyncSubmitCtx.onInlineResult,
    });

    switch (result) {
        .submitted => {
            if (inline_ctx.result) |inline_result| {
                inline_ctx.result = null;
                abandonReceiver(state);
                AsyncSubmitCtx.applyInlineResult(inline_result);
            }
        },
        .local_response => |response_in| {
            var response = response_in;
            defer response.deinit();
            abandonReceiver(state);
            conn.finishInflightQuery();
            state.inflight_query = false;
            logLocalResponse(scope, request_id, stream_id, response);
            try submitErrorFn(ctx, session, stream_id, response.status, response.bodySlice());
        },
    }

    return request_id;
}

fn logLocalResponse(scope: []const u8, request_id: [8]u8, stream_id: i32, response: response_types.DoHResponse) void {
    if (response.status < 500) {
        logger.debugWithId(scope, &request_id, "HTTP/2 DoH 请求本地拒绝: status={d} body={s} stream_id={d}", .{ response.status, response.bodySlice(), stream_id });
    }
}

fn abandonReceiver(state: *StreamState) void {
    var receiver = state.receiver.?;
    state.receiver = null;
    const mailbox = receiver.mailbox.?;
    const ticket = receiver.ticket;
    receiver.deinit();
    mailbox.abandon(ticket) catch platform.compat.process.terminateFailure();
}
