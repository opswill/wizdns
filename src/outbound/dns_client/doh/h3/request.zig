// outbound/dns_client/doh/h3/request.zig - DoH3 request headers and body reader

const nghttp3 = @import("../../../../platform/mod.zig").bindings.http3;
const doh3_stream = @import("stream.zig");

const H3_NV_FLAGS: u8 = nghttp3.NV_FLAG_NO_COPY_NAME | nghttp3.NV_FLAG_NO_COPY_VALUE | nghttp3.NV_FLAG_NEVER_INDEX;
const StreamContext = doh3_stream.StreamContext;

pub fn makeRequestHeaders(ctx: *const StreamContext, nva: *[7]nghttp3.Nv) void {
    nva[0] = nghttp3.make_nv(":method", "POST", H3_NV_FLAGS);
    nva[1] = nghttp3.make_nv(":scheme", "https", H3_NV_FLAGS);
    nva[2] = nghttp3.make_nv(":authority", ctx.request_ctx.authority, H3_NV_FLAGS);
    nva[3] = nghttp3.make_nv(":path", ctx.request_ctx.path, H3_NV_FLAGS);
    nva[4] = nghttp3.make_nv("content-type", "application/dns-message", H3_NV_FLAGS);
    nva[5] = nghttp3.make_nv("content-length", ctx.request_ctx.contentLength(), H3_NV_FLAGS);
    nva[6] = nghttp3.make_nv("accept", "application/dns-message", H3_NV_FLAGS);
}

pub fn submitRequest(conn: *nghttp3.Connection, ctx: *StreamContext) c_int {
    var nva: [7]nghttp3.Nv = undefined;
    makeRequestHeaders(ctx, &nva);

    var data_reader: nghttp3.DataReader = undefined;
    data_reader.read_data = dataSourceReadCallback;

    return nghttp3.conn_submit_request(
        conn,
        ctx.stream_id,
        &nva,
        nva.len,
        &data_reader,
        ctx,
    );
}

pub fn dataSourceReadCallback(
    conn: ?*nghttp3.Connection,
    stream_id: i64,
    vec: [*c]nghttp3.Vec,
    veccnt: usize,
    pflags: [*c]u32,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) nghttp3.c.nghttp3_ssize {
    _ = conn;
    _ = stream_id;
    _ = user_data;

    const ctx: *StreamContext = if (stream_user_data) |ud|
        @ptrCast(@alignCast(ud))
    else {
        pflags.* |= nghttp3.DATA_FLAG_EOF;
        return 0;
    };
    if (ctx.request_committed_offset >= ctx.request_data.len) {
        pflags.* |= nghttp3.DATA_FLAG_EOF;
        return 0;
    }

    const remaining = ctx.request_data.len - ctx.request_committed_offset;
    const max_send: usize = if (veccnt > 0) 65536 else 0;
    const to_send = @min(remaining, max_send);

    if (veccnt > 0 and to_send > 0) {
        vec[0].base = @constCast(ctx.request_data[ctx.request_committed_offset..].ptr);
        vec[0].len = to_send;
        ctx.request_committed_offset += to_send;
        if (ctx.request_committed_offset >= ctx.request_data.len) {
            pflags.* |= nghttp3.DATA_FLAG_EOF;
        }
        return 1;
    }

    return 0;
}
