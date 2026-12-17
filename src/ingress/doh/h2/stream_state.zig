// ingress/doh/h2/stream_state.zig - HTTP/2 per-stream request state.

const std = @import("std");
const request_types = @import("../request/types.zig");
const async_query_types = @import("../../../runtime/async_query_types.zig");
const doh = @import("../../../wire/doh.zig");
const logger = @import("../../../observability/logger.zig");
const request_limits = @import("../request_limits.zig");
const response_state = @import("response_state.zig");
const response_headers = @import("../response/headers.zig");

const ResponseState = response_state.ResponseState;
const CancelFlag = async_query_types.CancelFlag;

pub const StreamState = struct {
    stream_id: i32,
    method: ?request_types.HttpMethod = null,
    path_owned: ?[]u8 = null,
    path_is_default: bool = false,
    content_type_owned: ?[]u8 = null,
    content_type_is_dns_message: bool = false,
    method_seen: bool = false,
    path_seen: bool = false,
    content_type_seen: bool = false,
    headers_size: usize = 0,
    header_count: usize = 0,
    body_inline: [request_limits.INLINE_BODY_BYTES]u8 = undefined,
    body_len: usize = 0,
    body_heap: std.ArrayList(u8),
    body_on_heap: bool = false,
    responded: bool = false,
    // request_id 只用于单个 HTTP/2 stream 的链路日志追踪。
    request_id: ?[8]u8 = null,
    response: ?ResponseState = null,
    allocator: std.mem.Allocator,
    inflight_query: bool = false,
    receiver: ?@import("connection.zig").ResultQueue.Receiver = null,
    close_pending: bool = false,
    active_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    free_next: ?*@This() = null,
    owner_conn: ?*anyopaque = null,
    get_decode_inline: [request_limits.INLINE_GET_DECODE_BYTES]u8 = undefined,
    cancel_requested: ?*CancelFlag = null,

    pub fn init(allocator: std.mem.Allocator, stream_id: i32) StreamState {
        return .{
            .stream_id = stream_id,
            .body_heap = .empty,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *StreamState) void {
        std.debug.assert(self.receiver == null and !self.inflight_query);
        self.releaseCancelFlag();
        if (self.path_owned) |p| self.allocator.free(p);
        if (self.content_type_owned) |ct| self.allocator.free(ct);
        self.body_heap.deinit(self.allocator);
        if (self.response) |*response| response.deinit();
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

    pub fn applyHeader(self: *StreamState, name: []const u8, value: []const u8) !void {
        if (self.header_count >= request_limits.MAX_HEADER_FIELDS) return error.TooManyHeaders;
        const remaining = request_limits.MAX_HEADER_BYTES -| self.headers_size;
        if (name.len > remaining or value.len > remaining - name.len) return error.HeadersTooLarge;
        self.header_count += 1;
        self.headers_size += name.len + value.len;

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
            if (!self.path_is_default) {
                self.path_owned = try self.allocator.dupe(u8, value);
            }
            return;
        }

        if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (self.content_type_seen) return error.DuplicateHeader;
            self.content_type_seen = true;
            self.content_type_is_dns_message = doh.isDnsMessageContentType(value);
            if (!self.content_type_is_dns_message) {
                self.content_type_owned = try self.allocator.dupe(u8, value);
            }
        }
    }

    pub fn appendBody(self: *StreamState, data: []const u8) !void {
        if (data.len > request_limits.MAX_BODY_BYTES -| self.body_len) return error.BodyTooLarge;
        const new_len = self.body_len + data.len;
        if (new_len > request_limits.MAX_BODY_BYTES) return error.BodyTooLarge;

        if (!self.body_on_heap and new_len <= request_limits.INLINE_BODY_BYTES) {
            @memcpy(self.body_inline[self.body_len..new_len], data);
            self.body_len = new_len;
            return;
        }

        if (!self.body_on_heap) {
            try self.body_heap.ensureTotalCapacity(self.allocator, new_len);
            self.body_heap.appendSliceAssumeCapacity(self.body_inline[0..self.body_len]);
            self.body_on_heap = true;
        }

        try self.body_heap.appendSlice(self.allocator, data);
        self.body_len = new_len;
    }

    pub fn bodySlice(self: *const StreamState) []const u8 {
        return if (self.body_on_heap) self.body_heap.items else self.body_inline[0..self.body_len];
    }

    pub fn ensureRequestId(self: *StreamState) [8]u8 {
        if (self.request_id) |request_id| return request_id;
        var request_id: [8]u8 = undefined;
        logger.generateRequestId(&request_id);
        self.request_id = request_id;
        return request_id;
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
