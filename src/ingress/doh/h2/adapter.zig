// nghttp2 callbacks for HTTP/2 DoH streams.

const nghttp2 = @import("../../../platform/mod.zig").bindings.http2;
const logger = @import("../../../observability/logger.zig");
const context_mod = @import("context.zig");
const stream_state = @import("stream_state.zig");

const ConnContext = context_mod.ConnContext;
const StreamState = stream_state.StreamState;
const NGHTTP2_FRAME_DATA: u8 = 0x0;
const NGHTTP2_FRAME_HEADERS: u8 = 0x1;

pub fn install(
    callbacks: ?*nghttp2.nghttp2_session_callbacks,
    comptime scope: []const u8,
    comptime processRequestFn: anytype,
    comptime submitErrorFn: anytype,
    comptime resetStreamFn: anytype,
) void {
    const CallbackSet = struct {
        fn onBeginHeaders(
            session: ?*nghttp2.nghttp2_session,
            frame: ?*const anyopaque,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const headers: *const nghttp2.nghttp2_headers = @ptrCast(@alignCast(frame.?));
            if (headers.cat != nghttp2.NGHTTP2_HCAT_REQUEST) return 0;
            const ctx: *ConnContext = @ptrCast(@alignCast(user_data.?));
            const state = ctx.createStream(headers.hd.stream_id) catch |err| {
                if (err == error.CapacityExceeded) {
                    _ = nghttp2.nghttp2_submit_rst_stream(session, nghttp2.NGHTTP2_FLAG_NONE, headers.hd.stream_id, nghttp2.NGHTTP2_REFUSED_STREAM);
                    return nghttp2.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                }
                return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
            };
            _ = nghttp2.nghttp2_session_set_stream_user_data(session, headers.hd.stream_id, state);
            return 0;
        }

        fn onHeader(
            session: ?*nghttp2.nghttp2_session,
            frame: ?*const anyopaque,
            name: [*]const u8,
            namelen: usize,
            value: [*]const u8,
            valuelen: usize,
            flags: u8,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = flags;
            const ctx: *ConnContext = @ptrCast(@alignCast(user_data.?));
            const name_slice = name[0..namelen];
            const value_slice = value[0..valuelen];

            const headers_frame: *const nghttp2.nghttp2_headers = @ptrCast(@alignCast(frame.?));
            const hd = &headers_frame.hd;
            if (hd.type != NGHTTP2_FRAME_HEADERS or headers_frame.cat != nghttp2.NGHTTP2_HCAT_REQUEST) {
                // Ignore HTTP/2 trailers and non-request header frames per RFC 9113.
                return 0;
            }
            const state = context_mod.getStreamState(session, hd.stream_id);
            if (state.responded) return 0;
            state.applyHeader(name_slice, value_slice) catch |err| switch (err) {
                error.TooManyHeaders => submitHeaderError(ctx, session, state, hd.stream_id, 413, "too many headers") catch return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE,
                error.HeadersTooLarge => submitHeaderError(ctx, session, state, hd.stream_id, 413, "headers too large") catch return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE,
                error.DuplicateHeader => submitHeaderError(ctx, session, state, hd.stream_id, 400, "duplicate request header") catch return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE,
                else => return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE,
            };

            return 0;
        }

        fn submitHeaderError(ctx: *ConnContext, session: ?*nghttp2.nghttp2_session, state: *StreamState, stream_id: i32, status: u16, message: []const u8) !void {
            state.responded = true;
            submitErrorFn(ctx, session, stream_id, status, message) catch {
                try resetStreamFn(session, stream_id);
            };
        }

        fn onDataChunk(
            session: ?*nghttp2.nghttp2_session,
            flags: u8,
            stream_id: i32,
            data: [*]const u8,
            len: usize,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = flags;
            const ctx: *ConnContext = @ptrCast(@alignCast(user_data.?));
            const state = context_mod.getStreamState(session, stream_id);
            if (state.responded) return 0;
            state.appendBody(data[0..len]) catch |err| switch (err) {
                error.BodyTooLarge => {
                    state.responded = true;
                    submitErrorFn(ctx, session, stream_id, 413, "payload too large") catch {
                        resetStreamFn(session, stream_id) catch return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
                    };
                    return 0;
                },
                else => return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE,
            };
            return 0;
        }

        fn onFrameRecv(
            session: ?*nghttp2.nghttp2_session,
            frame: ?*const anyopaque,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const ctx: *ConnContext = @ptrCast(@alignCast(user_data.?));
            const hd: *const nghttp2.nghttp2_frame_hd = @ptrCast(@alignCast(frame.?));

            if ((hd.type == NGHTTP2_FRAME_HEADERS or hd.type == NGHTTP2_FRAME_DATA) and (hd.flags & nghttp2.NGHTTP2_FLAG_END_STREAM) != 0) {
                const state = context_mod.getStreamState(session, hd.stream_id);
                if (state.responded) return 0;
                state.responded = true;
                _ = processRequestFn(ctx, session, state, scope) catch |err| {
                    const fallback_request_id = state.ensureRequestId();
                    logger.errWithId(scope, &fallback_request_id, "处理 HTTP/2 请求失败: error={s}", .{@errorName(err)});

                    submitErrorFn(ctx, session, hd.stream_id, 500, "internal server error") catch |submit_err| {
                        logger.errWithId(scope, &fallback_request_id, "提交 stream 级错误响应失败: protocol=http2 error={s}", .{@errorName(submit_err)});
                        resetStreamFn(session, hd.stream_id) catch |reset_err| {
                            logger.errWithId(scope, &fallback_request_id, "重置异常 stream 失败: protocol=http2 error={s}", .{@errorName(reset_err)});
                            return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
                        };
                    };
                    return 0;
                };
            }
            return 0;
        }

        fn onStreamClose(
            session: ?*nghttp2.nghttp2_session,
            stream_id: i32,
            error_code: u32,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = error_code;
            const ctx: *ConnContext = @ptrCast(@alignCast(user_data.?));
            if (session) |sess| {
                const state: ?*StreamState = if (nghttp2.nghttp2_session_get_stream_user_data(sess, stream_id)) |ud|
                    @ptrCast(@alignCast(ud))
                else
                    null;
                _ = nghttp2.nghttp2_session_set_stream_user_data(sess, stream_id, null);
                if (state) |s| {
                    ctx.closeStreamState(s);
                    return 0;
                }
            }
            return 0;
        }
    };

    nghttp2.nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, CallbackSet.onBeginHeaders);
    nghttp2.nghttp2_session_callbacks_set_on_header_callback(callbacks, CallbackSet.onHeader);
    nghttp2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, CallbackSet.onDataChunk);
    nghttp2.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, CallbackSet.onFrameRecv);
    nghttp2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, CallbackSet.onStreamClose);
}
