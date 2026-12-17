// ingress/doh/h3/stream_state.zig - HTTP/3 per-stream request and response state

const std = @import("std");
const result_mailbox = @import("../../quic/result_mailbox.zig");
const async_query_types = @import("../../../runtime/async_query_types.zig");
const doh = @import("../../../wire/doh.zig");
const response_body_mod = @import("../../../runtime/response_body.zig");
const request_limits = @import("../request_limits.zig");
const request_types = @import("../request/types.zig");
const response_headers = @import("../response/headers.zig");

const ResponseBody = response_body_mod.ResponseBody;
const CancelFlag = async_query_types.CancelFlag;

pub const StreamState = struct {
    free_next: ?*@This() = null,
    index_node: @import("../../../runtime/listener/quic_streams.zig").Node = undefined,
    active_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    allocator: std.mem.Allocator,
    conn: *anyopaque,
    stream_id: i64,

    // request_id 只用于“单个请求”的日志追踪。
    // HTTP/3 每个请求绑定到一个 stream，因此把 request_id 绑定到 stream。
    request_id: ?[8]u8 = null,

    method: ?request_types.HttpMethod = null,
    path_owned: ?[]u8 = null,
    path_is_default: bool = false,
    content_type_owned: ?[]u8 = null,
    content_type_is_dns_message: bool = false,
    method_seen: bool = false,
    path_seen: bool = false,
    content_type_seen: bool = false,
    body_inline: [request_limits.INLINE_BODY_BYTES]u8 = undefined,
    body_heap: std.ArrayList(u8),
    body_len: usize = 0,
    body_on_heap: bool = false,

    responded: bool = false,
    // 避免同一 stream 在 END_STREAM/重入情况下重复提交上游查询。
    processing: bool = false,
    receiver: ?result_mailbox.Mailbox.Receiver = null,
    close_pending: bool = false,
    headers_size: usize = 0,
    header_count: usize = 0,
    resp_status: u16 = 0,
    resp_body: ResponseBody = .empty,
    resp_ready: bool = false,
    resp_content_length_buf: [32]u8 = undefined,
    resp_content_length_len: usize = 0,
    get_decode_inline: [request_limits.INLINE_GET_DECODE_BYTES]u8 = undefined,
    // DoH3 响应体是静态 buffer。
    // 按 nghttp3 官方 server 示例，read_data 回调每次都返回整段 buffer，
    // 真实消费偏移由 nghttp3 内部配合 conn_add_write_offset 跟踪；
    // 应用层不要自己推进 body offset，否则容易把未真正发送的字节“跳过去”。
    cancel_requested: ?*CancelFlag = null,

    pub fn init(allocator: std.mem.Allocator, conn: *anyopaque, stream_id: i64) StreamState {
        return .{ .allocator = allocator, .conn = conn, .stream_id = stream_id, .body_heap = .empty };
    }

    pub fn deinit(self: *StreamState) void {
        std.debug.assert(self.receiver == null);
        self.releaseCancelFlag();
        if (self.path_owned) |path| self.allocator.free(path);
        if (self.content_type_owned) |content_type| self.allocator.free(content_type);
        self.body_heap.deinit(self.allocator);
        self.resp_body.deinit();
    }

    pub fn ensureCancelFlag(self: *StreamState) !*CancelFlag {
        if (self.cancel_requested) |flag| return flag;
        const flag = try CancelFlag.create(self.allocator, false);
        self.cancel_requested = flag;
        return flag;
    }

    pub fn cancelQuery(self: *StreamState) void {
        if (self.cancel_requested) |flag| flag.cancel();
    }

    fn releaseCancelFlag(self: *StreamState) void {
        if (self.cancel_requested) |flag| {
            flag.cancel();
            flag.release();
            self.cancel_requested = null;
        }
    }

    pub fn appendBody(self: *StreamState, payload: []const u8) !void {
        if (payload.len > request_limits.MAX_BODY_BYTES -| self.body_len) return error.BodyTooLarge;
        const new_len = self.body_len + payload.len;
        if (new_len > request_limits.MAX_BODY_BYTES) return error.BodyTooLarge;

        if (!self.body_on_heap and new_len <= request_limits.INLINE_BODY_BYTES) {
            @memcpy(self.body_inline[self.body_len..new_len], payload);
            self.body_len = new_len;
            return;
        }

        if (!self.body_on_heap) {
            try self.body_heap.ensureTotalCapacity(self.allocator, new_len);
            self.body_heap.appendSliceAssumeCapacity(self.body_inline[0..self.body_len]);
            self.body_on_heap = true;
        }

        try self.body_heap.appendSlice(self.allocator, payload);
        self.body_len = new_len;
    }

    pub fn applyHeader(self: *StreamState, name: []const u8, value: []const u8) !void {
        if (std.mem.eql(u8, name, ":method")) {
            if (self.method_seen) return error.DuplicateHeader;
            self.method_seen = true;
            self.method = request_types.HttpMethod.fromSlice(value);
            return;
        }

        if (std.mem.eql(u8, name, ":path")) {
            if (self.path_seen) return error.DuplicateHeader;
            self.path_seen = true;
            self.path_is_default = std.mem.eql(u8, value, "/dns-query");
            if (!self.path_is_default) self.path_owned = try self.allocator.dupe(u8, value);
            return;
        }

        if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (self.content_type_seen) return error.DuplicateHeader;
            self.content_type_seen = true;
            self.content_type_is_dns_message = doh.isDnsMessageContentType(value);
            if (!self.content_type_is_dns_message) self.content_type_owned = try self.allocator.dupe(u8, value);
        }
    }

    pub fn bodySlice(self: *const StreamState) []const u8 {
        return if (self.body_on_heap) self.body_heap.items else self.body_inline[0..self.body_len];
    }

    pub fn respContentLength(self: *const StreamState) []const u8 {
        return self.resp_content_length_buf[0..self.resp_content_length_len];
    }

    pub fn setRespContentLength(self: *StreamState, body_len: usize) !void {
        self.resp_content_length_len = (try std.mem.print(&self.resp_content_length_buf, "{d}", .{body_len})).len;
    }

    pub fn pathSlice(self: *const StreamState) ?[]const u8 {
        if (self.path_is_default) return "/dns-query";
        if (self.path_owned) |path| return path;
        return null;
    }

    pub fn contentTypeSlice(self: *const StreamState) ?[]const u8 {
        if (self.content_type_is_dns_message) return response_headers.DNS_MESSAGE_CONTENT_TYPE;
        if (self.content_type_owned) |content_type| return content_type;
        return null;
    }
};
