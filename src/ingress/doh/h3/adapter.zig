// ingress/doh/h3/adapter.zig - HTTP/3 DoH request parsing helpers

const std = @import("std");
const request_limits = @import("../request_limits.zig");
const stream_state = @import("stream_state.zig");

const platform = @import("../../../platform/mod.zig");
const nghttp3 = platform.bindings.http3;

const StreamState = stream_state.StreamState;

pub const HeaderError = error{
    TooManyHeaders,
    HeadersTooLarge,
    DuplicateHeader,
    OutOfMemory,
};

pub const BodyError = error{
    BodyTooLarge,
    OutOfMemory,
};

pub fn applyHeader(st: *StreamState, name: ?*nghttp3.c.nghttp3_rcbuf, value: ?*nghttp3.c.nghttp3_rcbuf) HeaderError!void {
    const n = rcbufToSlice(name);
    const v = rcbufToSlice(value);
    if (st.header_count >= request_limits.MAX_HEADER_FIELDS) {
        return error.TooManyHeaders;
    }
    const remaining = if (st.headers_size >= request_limits.MAX_HEADER_BYTES) 0 else request_limits.MAX_HEADER_BYTES - st.headers_size;
    if (n.len > remaining or v.len > remaining - n.len) {
        return error.HeadersTooLarge;
    }
    st.header_count += 1;
    st.headers_size += n.len + v.len;

    st.applyHeader(n, v) catch |err| switch (err) {
        error.DuplicateHeader => return error.DuplicateHeader,
        else => return error.OutOfMemory,
    };
}

pub fn appendBody(st: *StreamState, payload: []const u8) BodyError!void {
    st.appendBody(payload) catch |err| switch (err) {
        error.BodyTooLarge => return error.BodyTooLarge,
        else => return error.OutOfMemory,
    };
}

fn rcbufToSlice(rc: ?*nghttp3.c.nghttp3_rcbuf) []const u8 {
    if (rc == null) return "";
    const v = nghttp3.c.nghttp3_rcbuf_get_buf(rc.?);
    const p: [*]const u8 = @ptrCast(v.base);
    return p[0..v.len];
}
