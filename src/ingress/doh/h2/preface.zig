// HTTP/2 DoH request preparation helpers.

const std = @import("std");
const platform = @import("../../../platform/mod.zig");

const nghttp2 = platform.bindings.http2;
const H2_PREFACE = nghttp2.NGHTTP2_CLIENT_CONNECTION_PREFACE;
const H2_PREFACE_LEN: usize = nghttp2.NGHTTP2_CLIENT_CONNECTION_PREFACE_LEN;

pub fn validateInitialHttp2Preface(initial_data: []const u8) !void {
    if (initial_data.len == 0) return;

    const prefix_len = @min(initial_data.len, H2_PREFACE_LEN);
    // 收到的首包如果已经明确不是 HTTP/2 preface，就不要继续发送 SETTINGS，
    // 否则会把一条 H1 请求硬塞进 H2 会话路径，后续错误会被放大成更难定位的 TLS 写异常。
    if (!std.mem.eql(u8, initial_data[0..prefix_len], H2_PREFACE[0..prefix_len])) {
        return error.Http2ProtocolMismatch;
    }
}
