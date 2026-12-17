// ingress/doh/h3/response_submit.zig - HTTP/3 response body and header helpers

const std = @import("std");
const response_body_mod = @import("../../../runtime/response_body.zig");
const logger = @import("../../../observability/logger.zig");
const stream_state = @import("stream_state.zig");
const response_headers = @import("../response/headers.zig");

const platform = @import("../../../platform/mod.zig");
const nghttp3 = platform.bindings.http3;

const SCOPE = "listener.doh3";
const ResponseBody = response_body_mod.ResponseBody;
const StreamState = stream_state.StreamState;

pub fn clearResponse(st: *StreamState) void {
    st.resp_body.deinit();
    st.resp_ready = false;
    st.resp_content_length_len = 0;
    st.resp_status = 0;
}

pub fn setTextResponse(allocator: std.mem.Allocator, st: *StreamState, status: u16, msg: []const u8) !void {
    const body = try allocator.dupe(u8, msg);
    st.resp_body.deinit();
    st.resp_body = ResponseBody.allocatorOwned(allocator, body);
    st.resp_ready = true;
    errdefer clearResponse(st);

    try st.setRespContentLength(body.len);
    st.resp_status = status;
}

pub fn setDnsResponseBody(st: *StreamState, body: *ResponseBody) !void {
    const resp = body.slice();
    st.resp_body.deinit();
    st.resp_body = ResponseBody.moveFrom(body);
    st.resp_ready = true;
    errdefer clearResponse(st);

    try st.setRespContentLength(resp.len);
    st.resp_status = 200;
}

pub fn setAndSubmitDnsResponseBody(
    h3: *nghttp3.Connection,
    stream_id: i64,
    st: *StreamState,
    body: *ResponseBody,
) !c_int {
    try setDnsResponseBody(st, body);
    const rv = submitDnsResponse(h3, stream_id, st);
    if (rv != 0) clearResponse(st);
    return rv;
}

pub fn makeTextHeaders(status: u16, content_length: []const u8) [3]nghttp3.Nv {
    return .{
        nghttp3.make_nv(":status", statusText(status), nghttp3.NV_FLAG_NONE),
        nghttp3.make_nv("content-type", response_headers.TEXT_CONTENT_TYPE, nghttp3.NV_FLAG_NONE),
        nghttp3.make_nv("content-length", content_length, nghttp3.NV_FLAG_NONE),
    };
}

pub fn makeDnsHeaders(content_length: []const u8) [3]nghttp3.Nv {
    return .{
        nghttp3.make_nv(":status", "200", nghttp3.NV_FLAG_NONE),
        nghttp3.make_nv("content-type", response_headers.DNS_MESSAGE_CONTENT_TYPE, nghttp3.NV_FLAG_NONE),
        nghttp3.make_nv("content-length", content_length, nghttp3.NV_FLAG_NONE),
    };
}

pub fn submitTextResponse(h3: *nghttp3.Connection, stream_id: i64, st: *StreamState, status: u16) c_int {
    var nva = makeTextHeaders(status, st.respContentLength());
    return submitResponse(h3, stream_id, st, &nva);
}

pub fn submitDnsResponse(h3: *nghttp3.Connection, stream_id: i64, st: *StreamState) c_int {
    var nva = makeDnsHeaders(st.respContentLength());
    return submitResponse(h3, stream_id, st, &nva);
}

fn submitResponse(h3: *nghttp3.Connection, stream_id: i64, st: *StreamState, headers: []nghttp3.Nv) c_int {
    const rv = nghttp3.c.nghttp3_conn_set_stream_user_data(h3, stream_id, st);
    if (rv != 0) return rv;
    var dr = dataReader();
    return nghttp3.conn_submit_response(h3, stream_id, headers.ptr, headers.len, &dr);
}

pub fn dataReader() nghttp3.DataReader {
    var dr: nghttp3.DataReader = undefined;
    dr.read_data = readDataCallback;
    return dr;
}

fn statusText(status: u16) []const u8 {
    return switch (status) {
        200 => "200",
        400 => "400",
        404 => "404",
        405 => "405",
        413 => "413",
        502 => "502",
        503 => "503",
        else => "500",
    };
}

fn streamStateFromUserData(stream_user_data: ?*anyopaque, callback_name: []const u8, stream_id: i64) ?*StreamState {
    const ptr = stream_user_data orelse {
        logger.warn(SCOPE, "回调缺少 stream user_data: protocol=doh3 callback={s} stream_id={d}", .{ callback_name, stream_id });
        return null;
    };
    return @ptrCast(@alignCast(ptr));
}

fn readDataCallback(
    conn: ?*nghttp3.Connection,
    stream_id: i64,
    vec: [*c]nghttp3.Vec,
    veccnt: usize,
    pflags: [*c]u32,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) nghttp3.c.nghttp3_ssize {
    _ = conn;
    _ = user_data;

    const st = streamStateFromUserData(stream_user_data, "readDataCallback", stream_id) orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
    if (!st.resp_ready) {
        pflags.* |= nghttp3.DATA_FLAG_EOF;
        return 0;
    }
    const body = st.resp_body.slice();
    if (body.len == 0) {
        pflags.* |= nghttp3.DATA_FLAG_EOF;
        return 0;
    }

    if (veccnt == 0) return 0;

    vec[0].base = @constCast(body.ptr);
    vec[0].len = body.len;
    pflags.* |= nghttp3.DATA_FLAG_EOF;
    return 1;
}
