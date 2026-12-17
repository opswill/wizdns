// outbound/dns_client/doh/h3/response.zig - DoH3 response stream state updates

const std = @import("std");
const nghttp3 = @import("../../../../platform/mod.zig").bindings.http3;
const doh3_stream = @import("stream.zig");
const dns_framing = @import("../../../../wire/dns/mod.zig").framing;

const StreamContext = doh3_stream.StreamContext;

pub fn failOnStreamClosed(ctx: *StreamContext) void {
    if (ctx.response_complete or ctx.failed != null or ctx.canceled) return;
    if (ctx.http_status != 0 and ctx.http_status != 200) {
        ctx.failed = error.HttpError;
        return;
    }
    ctx.failed = error.ConnectionClosed;
}

pub fn appendData(ctx: *StreamContext, data: [*c]const u8, datalen: usize) !void {
    if (ctx.failed != null or ctx.canceled) return;
    if (datalen == 0) return;
    if (data == null) return error.InvalidHttp3Data;
    if (datalen > dns_framing.MAX_PAYLOAD_BYTES -| ctx.response_data.items.len) return error.PayloadTooLarge;
    try ctx.response_data.appendSlice(ctx.allocator, data[0..datalen]);
}

pub fn applyHeader(ctx: *StreamContext, name: []const u8, value: []const u8) void {
    if (std.mem.eql(u8, name, ":status")) {
        ctx.http_status = std.fmt.parseInt(i32, value, 10) catch 0;
        if (ctx.http_status >= 200 and ctx.http_status != 200) {
            ctx.failed = ctx.failed orelse error.HttpError;
        }
    }
}

pub fn endStream(ctx: *StreamContext) void {
    if (ctx.failed != null or ctx.canceled) return;
    if (ctx.http_status != 200) {
        ctx.failed = error.HttpError;
        return;
    }
    if (ctx.response_data.items.len < 2) {
        ctx.failed = error.EmptyResponse;
        return;
    }
    ctx.response_complete = true;
}

pub fn rcbufToSlice(rc: ?*nghttp3.c.nghttp3_rcbuf) []const u8 {
    if (rc == null) return "";
    const v = nghttp3.c.nghttp3_rcbuf_get_buf(rc.?);
    const p: [*]const u8 = @ptrCast(v.base);
    return p[0..v.len];
}
