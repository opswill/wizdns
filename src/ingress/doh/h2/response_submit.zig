// HTTP/2 stream response submission helpers.

const std = @import("std");
const ResponseState = @import("response_state.zig").ResponseState;
const nghttp2 = @import("../../../platform/mod.zig").bindings.http2;
const response_body_mod = @import("../../../runtime/response_body.zig");
const context_mod = @import("context.zig");
const nghttp_mod = @import("nghttp.zig");
const stream_state = @import("stream_state.zig");
const response_headers = @import("../response/headers.zig");

const ResponseBody = response_body_mod.ResponseBody;
const ConnContext = context_mod.ConnContext;
const StreamState = stream_state.StreamState;

pub fn resetStream(session: ?*nghttp2.nghttp2_session, stream_id: i32) !void {
    const rc = nghttp2.nghttp2_submit_rst_stream(session, nghttp2.NGHTTP2_FLAG_NONE, stream_id, nghttp2.NGHTTP2_NO_ERROR);
    if (rc == 0 or rc == nghttp2.NGHTTP2_ERR_STREAM_CLOSED or rc == nghttp2.NGHTTP2_ERR_INVALID_STREAM_ID) return;
    return error.Http2ResetFailed;
}

pub fn submitError(ctx: *ConnContext, session: ?*nghttp2.nghttp2_session, stream_id: i32, status: u16, msg: []const u8) !void {
    const body = try ctx.allocator.alloc(u8, msg.len);
    @memmove(body, msg);
    var response_body = ResponseBody.allocatorOwned(ctx.allocator, body);
    errdefer response_body.deinit();
    const state = context_mod.getStreamState(session, stream_id);
    try submitResponseForState(session, state, status, response_headers.TEXT_CONTENT_TYPE, &response_body);
}

pub fn submitResponseForState(
    session: ?*nghttp2.nghttp2_session,
    state: *StreamState,
    status: u16,
    content_type: []const u8,
    body: *ResponseBody,
) !void {
    const stream_id = state.stream_id;
    std.debug.assert(state.response == null);
    state.response = ResponseState.init(status, ResponseBody.moveFrom(body));
    const response_state = &state.response.?;

    var headers = [_]nghttp2.nghttp2_nv{
        nghttp_mod.makeNv(":status", response_state.statusSlice()),
        nghttp_mod.makeNv("content-type", content_type),
    };

    var data_provider = nghttp2.nghttp2_data_provider2{
        .source = .{ .ptr = response_state },
        .read_callback = nghttp_mod.responseReadCallback,
    };

    const rc = nghttp2.nghttp2_submit_response2(session, stream_id, &headers, headers.len, &data_provider);
    if (rc != 0) {
        body.* = ResponseBody.moveFrom(&response_state.body);
        state.response = null;
        return error.Http2SubmitResponseFailed;
    }
}
