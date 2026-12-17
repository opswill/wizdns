// outbound/dns_client/doh/h3/stream.zig - DoH3 request stream state and buffers

const std = @import("std");
const intrusive_list = @import("../../../../runtime/intrusive_list.zig");
const deadline_queue = @import("../../../../runtime/intrusive_deadline_queue.zig");
const async_driver = @import("../../async_driver.zig");
const reuse_limits = @import("../../reuse_limits.zig");

pub const RequestContext = struct {
    authority: []const u8,
    path: []const u8,
    content_length_buf: [24]u8 = undefined,
    content_length_len: usize = 0,

    pub fn setContentLength(self: *RequestContext, dns_len: usize) !void {
        self.content_length_len = (try std.mem.print(&self.content_length_buf, "{d}", .{dns_len})).len;
    }

    pub fn contentLength(self: *const RequestContext) []const u8 {
        return self.content_length_buf[0..self.content_length_len];
    }
};

pub const StreamContext = struct {
    pending_link: intrusive_list.Link(@This()) = .{},
    ready_next: ?*@This() = null,
    allocator: std.mem.Allocator,
    token: async_driver.QueryToken = 0,
    response_data: std.ArrayList(u8),
    request_data: []u8,
    original_dns_id: u16 = 0,
    request_committed_offset: usize = 0,
    request_acked: usize = 0,
    stream_id: i64 = -1,
    stream_closed: bool = false,
    http_status: i32 = 0,
    response_complete: bool = false,
    failed: ?anyerror = null,
    canceled: bool = false,
    reaped: bool = false,
    write_pending: bool = false,
    deadline_ns: ?u64 = null,
    deadline_link: deadline_queue.Node(@This()) = .{},
    active_link: intrusive_list.Link(@This()) = .{},
    // Callback eligibility ends before protocol shutdown; the list retains cleanup ownership.
    active: bool = false,
    change_queued: bool = false,
    changed_next: ?*@This() = null,
    response_consumed: bool = false,
    request_ctx: RequestContext,

    pub fn init(
        allocator: std.mem.Allocator,
        authority: []const u8,
        path: []const u8,
    ) !StreamContext {
        return .{
            .allocator = allocator,
            .response_data = try std.ArrayList(u8).initCapacity(allocator, 1024),
            .request_data = &.{},
            .request_ctx = .{ .authority = authority, .path = path },
        };
    }

    pub fn prepare(
        self: *StreamContext,
        authority: []const u8,
        path: []const u8,
        dns_query: []const u8,
        original_dns_id: u16,
        deadline_ns: u64,
    ) !void {
        clearOrShrinkResponseBuffer(self.allocator, &self.response_data);
        if (self.request_data.len != dns_query.len) {
            self.request_data = try self.allocator.realloc(self.request_data, dns_query.len);
        }
        @memcpy(self.request_data[0..dns_query.len], dns_query);
        var request_ctx = RequestContext{
            .authority = authority,
            .path = path,
        };
        try request_ctx.setContentLength(dns_query.len);
        self.resetRequestState(original_dns_id, deadline_ns, request_ctx);
    }

    pub fn prepareOwned(
        self: *StreamContext,
        authority: []const u8,
        path: []const u8,
        dns_query: []u8,
        original_dns_id: u16,
        deadline_ns: u64,
    ) !void {
        var request_ctx = RequestContext{
            .authority = authority,
            .path = path,
        };
        try request_ctx.setContentLength(dns_query.len);
        clearOrShrinkResponseBuffer(self.allocator, &self.response_data);
        self.allocator.free(self.request_data);
        self.request_data = dns_query;
        self.resetRequestState(original_dns_id, deadline_ns, request_ctx);
    }

    fn resetRequestState(self: *StreamContext, original_dns_id: u16, deadline_ns: u64, request_ctx: RequestContext) void {
        self.* = .{
            .allocator = self.allocator,
            .response_data = self.response_data,
            .request_data = self.request_data,
            .original_dns_id = original_dns_id,
            .deadline_ns = deadline_ns,
            .request_ctx = request_ctx,
        };
    }

    pub fn resetForPool(self: *StreamContext) void {
        clearOrShrinkResponseBuffer(self.allocator, &self.response_data);
        shrinkRequestBuffer(self.allocator, &self.request_data);
        self.* = .{
            .allocator = self.allocator,
            .response_data = self.response_data,
            .request_data = self.request_data,
            .request_ctx = self.request_ctx,
        };
    }

    pub fn acknowledgeRequest(self: *StreamContext, datalen: u64) bool {
        const acknowledged = std.math.cast(usize, datalen) orelse return false;
        if (self.request_acked > self.request_data.len) return false;
        if (acknowledged > self.request_data.len - self.request_acked) return false;
        self.request_acked += acknowledged;
        return true;
    }

    pub fn requestStorageCanBeReleased(self: *const StreamContext) bool {
        return self.stream_closed or self.request_acked == self.request_data.len;
    }

    pub fn deinit(self: *StreamContext) void {
        self.allocator.free(self.request_data);
        self.response_data.deinit(self.allocator);
    }
};

fn clearOrShrinkResponseBuffer(allocator: std.mem.Allocator, buf: *std.ArrayList(u8)) void {
    if (buf.capacity > reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES) {
        buf.clearAndFree(allocator);
        return;
    }
    buf.clearRetainingCapacity();
}

fn shrinkRequestBuffer(allocator: std.mem.Allocator, buf: *[]u8) void {
    if (buf.len <= reuse_limits.REQUEST_BUFFER_RETAIN_BYTES) return;
    allocator.free(buf.*);
    buf.* = &.{};
}
