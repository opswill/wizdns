// DoH/1 pooled request state.

const std = @import("std");
const intrusive_list = @import("../../../../runtime/intrusive_list.zig");
const async_driver = @import("../../async_driver.zig");
const doh1_http = @import("http.zig");
const http1_wire = @import("../../../../wire/http1.zig");
const reuse_limits = @import("../../reuse_limits.zig");

fn clearOrFreeBuffer(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, retain_limit: usize) void {
    if (buf.capacity > retain_limit) {
        buf.deinit(allocator);
        buf.* = .empty;
        return;
    }
    buf.clearRetainingCapacity();
}

pub const RequestContext = struct {
    pending_link: intrusive_list.Link(@This()) = .{},
    ready_next: ?*@This() = null,
    token: async_driver.QueryToken = 0,
    response_data: std.ArrayList(u8) = .empty,
    request_data: std.ArrayList(u8) = .empty,
    request_offset: usize = 0,
    response_complete: bool = false,
    original_dns_id: u16 = 0,
    status_code: u16 = 0,
    failed: ?anyerror = null,
    canceled: bool = false,
    reaped: bool = false,
    header_len: usize = 0,
    body_len: usize = 0,
    body_mode: doh1_http.ResponseBodyMode = .none,
    chunked_scanner: http1_wire.ChunkedMessageScanner = .{},
    connection_close: bool = false,

    pub fn prepare(
        self: *RequestContext,
        allocator: std.mem.Allocator,
        dns_query: []const u8,
        original_dns_id: u16,
        request_head_prefix: []const u8,
    ) !void {
        self.clearForReuse(allocator);

        var len_buf: [24]u8 = undefined;
        const content_length = try std.mem.print(&len_buf, "{d}", .{dns_query.len});

        const suffix = "\r\nConnection: keep-alive\r\n\r\n";
        const header_len = try std.math.add(usize, request_head_prefix.len, content_length.len);
        const with_suffix = try std.math.add(usize, header_len, suffix.len);
        const total_len = try std.math.add(usize, with_suffix, dns_query.len);
        try self.request_data.ensureTotalCapacity(allocator, total_len);
        self.request_data.appendSliceAssumeCapacity(request_head_prefix);
        self.request_data.appendSliceAssumeCapacity(content_length);
        self.request_data.appendSliceAssumeCapacity(suffix);
        self.request_data.appendSliceAssumeCapacity(dns_query);

        self.request_offset = 0;
        self.response_complete = false;
        self.original_dns_id = original_dns_id;
        self.failed = null;
        self.canceled = false;
        self.reaped = false;
    }

    pub fn clearForReuse(self: *RequestContext, allocator: std.mem.Allocator) void {
        clearOrFreeBuffer(&self.response_data, allocator, reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES);
        clearOrFreeBuffer(&self.request_data, allocator, reuse_limits.REQUEST_BUFFER_RETAIN_BYTES);
        self.resetScalars();
    }

    pub fn resetScalars(self: *RequestContext) void {
        self.token = 0;
        self.request_offset = 0;
        self.response_complete = false;
        self.original_dns_id = 0;
        self.status_code = 0;
        self.failed = null;
        self.canceled = false;
        self.reaped = false;
        self.header_len = 0;
        self.body_len = 0;
        self.body_mode = .none;
        self.chunked_scanner = .{};
        self.connection_close = false;
    }

    pub fn deinit(self: *RequestContext, allocator: std.mem.Allocator) void {
        self.response_data.deinit(allocator);
        self.request_data.deinit(allocator);
    }
};
