// nghttp2 callbacks for DoH/2 client.

const std = @import("std");
const protocol_error = @import("../../../../platform/mod.zig").bindings.protocol_error;
const nghttp2 = @import("../../../../platform/mod.zig").bindings.http2;
const dns_framing = @import("../../../../wire/dns/mod.zig").framing;

pub fn Handler(comptime Client: type, comptime StreamContext: type) type {
    return struct {
        pub fn isFinalHttpErrorStatus(status: i32) bool {
            return status >= 200 and status != 200;
        }

        pub fn makeNvNoCopy(name: []const u8, value: []const u8) nghttp2.nghttp2_nv {
            return .{
                .name = @constCast(name.ptr),
                .value = @constCast(value.ptr),
                .namelen = name.len,
                .valuelen = value.len,
                .flags = nghttp2.NGHTTP2_NV_FLAG_NO_COPY_NAME | nghttp2.NGHTTP2_NV_FLAG_NO_COPY_VALUE | nghttp2.NGHTTP2_NV_FLAG_NO_INDEX,
            };
        }

        pub fn onDataChunkRecvCallback(
            session: ?*nghttp2.nghttp2_session,
            flags: u8,
            stream_id: i32,
            data: [*]const u8,
            len: usize,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = flags;

            const self: *Client = if (user_data) |ud|
                @ptrCast(@alignCast(ud))
            else
                return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;

            const sess = session orelse return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
            const ctx = self.findActiveStreamById(stream_id) orelse return 0;
            defer self.noteStreamChanged(ctx);
            if (ctx.failed != null or ctx.canceled) return 0;

            appendResponseData(self, ctx, data[0..len]) catch |err| switch (err) {
                error.PayloadTooLarge => {
                    ctx.failed = err;
                    self.markStreamReady(ctx);
                    const result = nghttp2.nghttp2_submit_rst_stream(sess, nghttp2.NGHTTP2_FLAG_NONE, stream_id, nghttp2.NGHTTP2_NO_ERROR);
                    if (result != 0) {
                        self.callback_error = self.callback_error orelse protocol_error.fromCode(.http2, result, error.Nghttp2SubmitResetFailed);
                        return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
                    }
                    return 0;
                },
                else => {
                    ctx.failed = err;
                    self.callback_error = self.callback_error orelse err;
                    self.markStreamReady(ctx);
                    return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
                },
            };
            return 0;
        }

        pub fn appendResponseData(self: *Client, ctx: *StreamContext, data: []const u8) !void {
            if (data.len > dns_framing.MAX_PAYLOAD_BYTES -| ctx.response_data.items.len) {
                return error.PayloadTooLarge;
            }
            try ctx.response_data.appendSlice(self.allocator, data);
        }

        pub fn onStreamCloseCallback(
            session: ?*nghttp2.nghttp2_session,
            stream_id: i32,
            error_code: u32,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = session;
            const self: *Client = if (user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            if (self.findActiveStreamById(stream_id)) |ctx| {
                defer self.noteStreamChanged(ctx);
                if (error_code != nghttp2.NGHTTP2_NO_ERROR) {
                    ctx.failed = ctx.failed orelse error.ConnectionClosed;
                }
                ctx.response_complete = true;
            }
            return 0;
        }

        pub fn onFrameRecvCallback(
            session: ?*nghttp2.nghttp2_session,
            frame: ?*const anyopaque,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = session;
            const self: *Client = if (user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            const hd: *const nghttp2.nghttp2_frame_hd = if (frame) |value| @ptrCast(@alignCast(value)) else return 0;
            if (hd.type == nghttp2.NGHTTP2_SETTINGS and (hd.flags & nghttp2.NGHTTP2_FLAG_ACK) == 0) {
                self.notePeerSettingsReceived();
            }
            return 0;
        }

        pub fn onHeaderCallback(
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

            const self: *Client = if (user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            const name_str = name[0..namelen];
            if (!std.mem.eql(u8, name_str, ":status")) return 0;

            const hd: *const nghttp2.nghttp2_frame_hd = if (frame) |f| @ptrCast(@alignCast(f)) else return 0;
            const ctx = self.findActiveStreamById(hd.stream_id) orelse return 0;
            defer self.noteStreamChanged(ctx);
            if (ctx.failed != null or ctx.canceled) return 0;

            const value_str = value[0..valuelen];
            ctx.http_status = std.fmt.parseInt(i32, value_str, 10) catch 0;
            if (isFinalHttpErrorStatus(ctx.http_status)) {
                ctx.failed = error.HttpError;
                self.markStreamReady(ctx);
                if (session) |sess| {
                    const result = nghttp2.nghttp2_submit_rst_stream(sess, nghttp2.NGHTTP2_FLAG_NONE, hd.stream_id, nghttp2.NGHTTP2_NO_ERROR);
                    if (result != 0) {
                        self.callback_error = self.callback_error orelse protocol_error.fromCode(.http2, result, error.Nghttp2SubmitResetFailed);
                        return nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE;
                    }
                }
            }

            return 0;
        }

        pub fn dataSourceReadCallback(
            session: ?*nghttp2.nghttp2_session,
            stream_id: i32,
            buf: [*]u8,
            length: usize,
            data_flags: [*]u32,
            source: [*]nghttp2.nghttp2_data_source,
            user_data: ?*anyopaque,
        ) callconv(.c) nghttp2.nghttp2_ssize {
            _ = session;
            _ = source;

            const self: *Client = if (user_data) |ud| @ptrCast(@alignCast(ud)) else {
                data_flags[0] = nghttp2.NGHTTP2_DATA_FLAG_EOF;
                return 0;
            };
            const ctx = self.findActiveStreamById(stream_id) orelse {
                data_flags[0] = nghttp2.NGHTTP2_DATA_FLAG_EOF;
                return 0;
            };
            if (ctx.canceled or ctx.failed != null or ctx.request_offset >= ctx.request_data.len) {
                data_flags[0] = nghttp2.NGHTTP2_DATA_FLAG_EOF;
                return 0;
            }

            const remaining = ctx.request_data.len - ctx.request_offset;
            const to_read = @min(length, remaining);
            @memcpy(buf[0..to_read], ctx.request_data[ctx.request_offset .. ctx.request_offset + to_read]);
            ctx.request_offset += to_read;

            if (ctx.request_offset >= ctx.request_data.len) data_flags[0] = nghttp2.NGHTTP2_DATA_FLAG_EOF;
            return @intCast(to_read);
        }
    };
}
