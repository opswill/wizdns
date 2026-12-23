// Small nghttp2 callback helpers.

const std = @import("std");
const platform = @import("../../../platform/mod.zig");
const response_state_mod = @import("response_state.zig");

const nghttp2 = platform.bindings.http2;
const ResponseState = response_state_mod.ResponseState;

pub fn responseReadCallback(
    session: ?*nghttp2.nghttp2_session,
    stream_id: i32,
    buf: [*c]u8,
    length: usize,
    data_flags: [*c]u32,
    source: [*c]nghttp2.nghttp2_data_source,
    user_data: ?*anyopaque,
) callconv(.c) nghttp2.nghttp2_ssize {
    _ = session;
    _ = stream_id;
    _ = user_data;
    const response_state: *ResponseState = @ptrCast(@alignCast(source[0].ptr.?));
    const data = response_state.body.slice();
    const remaining = data.len - response_state.offset;
    const n = @min(length, remaining);
    if (n > 0) {
        @memmove(buf[0..n], data[response_state.offset .. response_state.offset + n]);
        response_state.offset += n;
    }
    if (response_state.offset >= data.len) {
        data_flags[0] |= nghttp2.NGHTTP2_DATA_FLAG_EOF;
    }
    return @intCast(n);
}

pub fn makeNv(name: []const u8, value: []const u8) nghttp2.nghttp2_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = nghttp2.NGHTTP2_NV_FLAG_NO_COPY_NAME | nghttp2.NGHTTP2_NV_FLAG_NO_COPY_VALUE | nghttp2.NGHTTP2_NV_FLAG_NO_INDEX,
    };
}
