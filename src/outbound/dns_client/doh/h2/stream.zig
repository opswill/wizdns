// DoH/2 stream state and reusable buffers.

const std = @import("std");
const intrusive_list = @import("../../../../runtime/intrusive_list.zig");
const deadline_queue = @import("../../../../runtime/intrusive_deadline_queue.zig");
const async_driver = @import("../../async_driver.zig");

pub const PENDING_SEND_RETAIN_BYTES: usize = 64 * 1024;

pub const PendingIoWait = enum {
    none,
    read,
    write,
};

pub const StreamContext = struct {
    pending_link: intrusive_list.Link(@This()) = .{},
    ready_next: ?*@This() = null,
    token: async_driver.QueryToken = 0,
    response_data: std.ArrayList(u8) = .empty,
    response_complete: bool = false,
    stream_id: i32 = -1,
    http_status: i32 = 0,
    original_dns_id: u16 = 0,
    request_data: []u8 = &.{},
    request_offset: usize = 0,
    failed: ?anyerror = null,
    canceled: bool = false,
    reaped: bool = false,
    deadline_ns: ?u64 = null,
    deadline_link: deadline_queue.Node(@This()) = .{},
    active_link: intrusive_list.Link(@This()) = .{},
    // Callback eligibility ends before protocol shutdown; the list retains cleanup ownership.
    active: bool = false,
    change_queued: bool = false,
    changed_next: ?*@This() = null,

    pub fn prepare(
        self: *StreamContext,
        allocator: std.mem.Allocator,
        dns_query: []const u8,
        deadline_ns: ?u64,
        original_dns_id: u16,
        response_retain_limit: usize,
    ) !void {
        clearOrFreeBuffer(&self.response_data, allocator, response_retain_limit);
        if (self.request_data.len != dns_query.len) {
            self.request_data = try allocator.realloc(self.request_data, dns_query.len);
        }
        @memcpy(self.request_data[0..dns_query.len], dns_query);
        self.resetRequestState(deadline_ns, original_dns_id);
    }

    pub fn prepareOwned(
        self: *StreamContext,
        allocator: std.mem.Allocator,
        dns_query: []u8,
        deadline_ns: ?u64,
        original_dns_id: u16,
        response_retain_limit: usize,
    ) void {
        clearOrFreeBuffer(&self.response_data, allocator, response_retain_limit);
        allocator.free(self.request_data);
        self.request_data = dns_query;
        self.resetRequestState(deadline_ns, original_dns_id);
    }

    fn resetRequestState(self: *StreamContext, deadline_ns: ?u64, original_dns_id: u16) void {
        self.response_complete = false;
        self.stream_id = -1;
        self.http_status = 0;
        self.original_dns_id = original_dns_id;
        self.request_offset = 0;
        self.failed = null;
        self.canceled = false;
        self.reaped = false;
        self.deadline_ns = deadline_ns;
    }

    pub fn deinit(self: *StreamContext, allocator: std.mem.Allocator) void {
        self.response_data.deinit(allocator);
        allocator.free(self.request_data);
    }
};

pub fn clearOrFreeBuffer(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, retain_limit: usize) void {
    if (buf.capacity > retain_limit) {
        buf.deinit(allocator);
        buf.* = .empty;
        return;
    }
    buf.clearRetainingCapacity();
}

pub fn shrinkRequestBuffer(ctx: *StreamContext, allocator: std.mem.Allocator, retain_limit: usize) void {
    if (ctx.request_data.len <= retain_limit) return;
    allocator.free(ctx.request_data);
    ctx.request_data = &.{};
}
