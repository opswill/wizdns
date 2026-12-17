// DoQ stream state and pooled buffer management.

const std = @import("std");
const intrusive_list = @import("../../../runtime/intrusive_list.zig");
const deadline_queue = @import("../../../runtime/intrusive_deadline_queue.zig");
const async_driver = @import("../async_driver.zig");
const packet = @import("../../../wire/dns/mod.zig");
const dns_framing = packet.framing;
const reuse_limits = @import("../reuse_limits.zig");

pub const StreamContext = struct {
    pending_link: intrusive_list.Link(@This()) = .{},
    ready_next: ?*@This() = null,
    allocator: std.mem.Allocator,
    token: async_driver.QueryToken = 0,
    original_dns_id: u16 = 0,
    response_len_buf: [2]u8 = undefined,
    response_len_read: usize = 0,
    response_expected_len: ?usize = null,
    response_data: std.ArrayList(u8),
    request_data: []u8,
    request_offset: usize = 0,
    request_acked: usize = 0,
    stream_id: i64 = -1,
    stream_closed: bool = false,
    response_complete: bool = false,
    failed: ?anyerror = null,
    canceled: bool = false,
    reaped: bool = false,
    write_pending: bool = false,
    write_link: std.DoublyLinkedList.Node = .{},
    send_next: ?*@This() = null,
    deadline_ns: ?u64 = null,
    deadline_link: deadline_queue.Node(@This()) = .{},
    active_link: intrusive_list.Link(@This()) = .{},
    // Callback eligibility ends before protocol shutdown; the list retains cleanup ownership.
    active: bool = false,
    change_queued: bool = false,
    changed_next: ?*@This() = null,
    response_consumed: bool = false,

    pub fn deinit(self: *StreamContext) void {
        self.allocator.free(self.request_data);
        self.response_data.deinit(self.allocator);
    }

    pub fn prepare(self: *StreamContext, dns_query: []const u8, deadline_ns: u64) !void {
        clearOrShrinkResponseBuffer(self.allocator, &self.response_data, reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES);
        if (dns_query.len < 2) return error.InvalidDnsPacket;
        if (dns_query.len > dns_framing.MAX_PAYLOAD_BYTES) return error.QueryTooLarge;
        const original_id = try packet.transaction_id.read(dns_query);
        const framed_len = dns_query.len + dns_framing.LENGTH_PREFIX_BYTES;
        if (self.request_data.len != framed_len) {
            self.request_data = try self.allocator.realloc(self.request_data, framed_len);
        }
        dns_framing.writeLengthPrefix(self.request_data[0..dns_framing.LENGTH_PREFIX_BYTES], dns_query.len) catch unreachable;
        @memcpy(self.request_data[dns_framing.LENGTH_PREFIX_BYTES .. dns_framing.LENGTH_PREFIX_BYTES + dns_query.len], dns_query);
        // RFC 9250 Section 4.2.1: clients MUST set the DNS Message ID to 0 on DoQ queries.
        packet.transaction_id.writeAssumeCapacity(self.request_data[dns_framing.LENGTH_PREFIX_BYTES..], 0);
        self.original_dns_id = original_id;
        self.request_offset = 0;
        self.request_acked = 0;
        self.stream_id = -1;
        self.stream_closed = false;
        self.response_complete = false;
        self.failed = null;
        self.canceled = false;
        self.reaped = false;
        self.write_pending = false;
        self.write_link = .{};
        self.send_next = null;
        self.deadline_ns = deadline_ns;
        self.response_len_read = 0;
        self.response_expected_len = null;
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

    pub fn noteStreamClosed(self: *StreamContext) void {
        self.stream_closed = true;
        if (!self.response_complete and self.failed == null and !self.canceled) {
            self.failed = error.ConnectionClosed;
        }
    }

    pub fn receiveResponseData(self: *StreamContext, data: []const u8, fin: bool) !void {
        var remaining = data;
        if (self.response_expected_len == null and self.response_len_read < self.response_len_buf.len) {
            const need = self.response_len_buf.len - self.response_len_read;
            const take = @min(need, remaining.len);
            @memcpy(self.response_len_buf[self.response_len_read .. self.response_len_read + take], remaining[0..take]);
            self.response_len_read += take;
            remaining = remaining[take..];
            if (self.response_len_read == self.response_len_buf.len) {
                const dns_len = try dns_framing.readLengthPrefix(self.response_len_buf[0..]);
                if (dns_len < 2) return error.InvalidDnsPacket;
                self.response_expected_len = dns_len;
            }
        }

        if (self.response_expected_len) |dns_len| {
            const have = self.response_data.items.len;
            if (have > dns_len or remaining.len > dns_len - have) return error.InvalidDnsPacket;
            try self.response_data.appendSlice(self.allocator, remaining);
        } else if (remaining.len != 0) {
            unreachable;
        }

        if (!fin) return;
        const expected = self.response_expected_len orelse return error.InvalidDnsPacket;
        if (self.response_data.items.len != expected) return error.InvalidDnsPacket;
        self.response_complete = true;
    }
};

pub fn clearOrShrinkResponseBuffer(allocator: std.mem.Allocator, buf: *std.ArrayList(u8), retain_limit: usize) void {
    if (buf.capacity > retain_limit) {
        buf.clearAndFree(allocator);
        return;
    }
    buf.clearRetainingCapacity();
}

pub fn shrinkRequestBuffer(allocator: std.mem.Allocator, ctx: *StreamContext, retain_limit: usize) void {
    if (ctx.request_data.len <= retain_limit) return;
    allocator.free(ctx.request_data);
    ctx.request_data = &.{};
}
