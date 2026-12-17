// ingress/doq/stream.zig - DoQ per-stream buffers and response state

const std = @import("std");
const intrusive_list = @import("../../runtime/intrusive_list.zig");
const result_mailbox = @import("../quic/result_mailbox.zig");
const query_operation = @import("../../query/operation.zig");
const response_body_mod = @import("../../runtime/response_body.zig");
const dns_framing = @import("../../wire/dns/mod.zig").framing;

const ResponseBody = response_body_mod.ResponseBody;

pub const StreamState = struct {
    free_next: ?*@This() = null,
    index_node: @import("../../runtime/listener/quic_streams.zig").Node = undefined,
    active_link: @import("../../runtime/intrusive_list.zig").Link(@This()) = .{},
    allocator: std.mem.Allocator,
    conn: *anyopaque,
    stream_id: i64,
    in_buf: std.ArrayList(u8),
    out_prefix: [2]u8 = [_]u8{ 0, 0 },
    out_prefix_len: usize = 0,
    out_body: ResponseBody = .empty,
    out_off: usize = 0,
    out_acked: usize = 0,
    out_ready: bool = false,
    responded: bool = false,
    // request_id 只用于“单个请求”的日志追踪。
    // DoQ 约定每 stream 一问一答，因此把 request_id 绑定到 stream。
    request_id: ?[8]u8 = null,
    // 一个 stream 只处理一次 query。
    // 使用 processing 避免在分片到达/重入回调时重复提交 job。
    processing: bool = false,
    receiver: ?result_mailbox.Mailbox.Receiver = null,
    close_pending: bool = false,
    output_queued: bool = false,
    output_link: intrusive_list.Link(@This()) = .{},
    query_len: usize = 0,
    operation: query_operation.Operation = query_operation.Operation.init(),

    pub fn init(allocator: std.mem.Allocator, conn: *anyopaque, stream_id: i64) StreamState {
        return .{ .allocator = allocator, .conn = conn, .stream_id = stream_id, .in_buf = .empty };
    }

    pub fn setResponseBody(self: *StreamState, body: *ResponseBody) !void {
        const body_slice = body.slice();
        dns_framing.writeLengthPrefix(self.out_prefix[0..], body_slice.len) catch |err| {
            return switch (err) {
                error.PayloadTooLarge => error.ResponseTooLarge,
                else => err,
            };
        };
        self.out_prefix_len = dns_framing.LENGTH_PREFIX_BYTES;
        self.out_body.deinit();
        self.out_body = ResponseBody.moveFrom(body);
        self.out_off = 0;
        self.out_acked = 0;
        self.out_ready = true;
    }

    pub fn acknowledgeResponse(self: *StreamState, offset: u64, datalen: u64) bool {
        if (datalen == 0) return true;
        if (!self.out_ready) return false;

        const end = std.math.add(u64, offset, datalen) catch return false;
        const submitted = std.math.cast(u64, self.out_off) orelse return false;
        if (end > submitted) return false;
        const acknowledged = std.math.cast(usize, datalen) orelse return false;
        const total_len = self.out_prefix_len + self.out_body.slice().len;
        if (self.out_acked > total_len) return false;
        if (acknowledged > total_len - self.out_acked) return false;

        self.out_acked += acknowledged;
        if (self.out_acked == total_len) self.clearResponse();
        return true;
    }

    pub fn clearResponse(self: *StreamState) void {
        self.out_body.deinit();
        self.out_prefix_len = 0;
        self.out_off = 0;
        self.out_acked = 0;
        self.out_ready = false;
    }

    pub fn deinit(self: *StreamState) void {
        std.debug.assert(self.receiver == null and !self.output_queued);
        self.operation.deinit();
        self.in_buf.deinit(self.allocator);
        self.clearResponse();
    }
};
