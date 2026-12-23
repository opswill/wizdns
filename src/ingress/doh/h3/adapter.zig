// ingress/doh/h3/adapter.zig - HTTP/3 DoH request parsing helpers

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

pub fn applyHeader(st: *StreamState, name: ?*nghttp3.c.nghttp3_rcbuf, value: ?*nghttp3.c.nghttp3_rcbuf) HeaderError!void {
    const n = rcbufToSlice(name);
    const v = rcbufToSlice(value);
    if (st.header_count >= request_limits.MAX_HEADER_FIELDS) {
        return error.TooManyHeaders;
    }
    const remaining = request_limits.MAX_HEADER_BYTES -| st.headers_size;
    if (n.len > remaining or v.len > remaining - n.len) {
        return error.HeadersTooLarge;
    }
    st.header_count += 1;
    st.headers_size += n.len + v.len;

    try st.applyHeader(n, v);
}

fn rcbufToSlice(rc: ?*nghttp3.c.nghttp3_rcbuf) []const u8 {
    if (rc == null) return "";
    const v = nghttp3.c.nghttp3_rcbuf_get_buf(rc.?);
    const p: [*]const u8 = @ptrCast(v.base);
    return p[0..v.len];
}
