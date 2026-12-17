// outbound/dns_client/dns_stream/framed_dns.zig - length-prefixed DNS stream request state

const std = @import("std");
const async_driver = @import("../async_driver.zig");
const dns_framing = @import("../../../wire/dns/mod.zig").framing;

pub const STREAM_PIPELINE_DEPTH: usize = 4;

pub const RequestContext = struct {
    pending_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    deadline_link: @import("../../../runtime/intrusive_deadline_queue.zig").Node(@This()) = .{},
    stage: enum { pending, inflight, completed } = .pending,
    token: async_driver.QueryToken = 0,
    framed_query_buf: std.ArrayList(u8) = .empty,
    framed_query: []u8 = &.{},
    original_id: u16 = 0,
    upstream_id: u16 = 0,
    expectation: ?@import("../../../wire/dns/response_validation.zig").QueryExpectation = null,
    send_off: usize = 0,
    response_len_buf: [2]u8 = undefined,
    response_len_read: usize = 0,
    response: ?[]u8 = null,
    response_off: usize = 0,
    deadline_ns: u64 = 0,
    canceled: bool = false,
    completion: async_driver.QueryResponse = .{ .token = 0 },

    pub fn setFramedQuery(self: *@This(), allocator: std.mem.Allocator, dns_query: []const u8) !void {
        if (dns_query.len > dns_framing.MAX_PAYLOAD_BYTES) return error.QueryTooLarge;
        const total_len = 2 + dns_query.len;
        self.framed_query_buf.clearRetainingCapacity();
        try self.framed_query_buf.ensureTotalCapacity(allocator, total_len);
        self.framed_query_buf.items.len = total_len;
        std.mem.writeInt(u16, self.framed_query_buf.items[0..2], @intCast(dns_query.len), .big);
        @memcpy(self.framed_query_buf.items[2..], dns_query);
        self.framed_query = self.framed_query_buf.items;
    }

    pub fn clearForReuse(self: *@This(), allocator: std.mem.Allocator, retain_limit: usize) void {
        if (self.framed_query_buf.capacity != 0) {
            if (self.framed_query_buf.capacity > retain_limit) {
                self.framed_query_buf.deinit(allocator);
                self.framed_query_buf = .empty;
            } else {
                self.framed_query_buf.clearRetainingCapacity();
            }
        } else if (self.framed_query.len != 0) {
            allocator.free(self.framed_query);
        }
        if (self.response) |body| allocator.free(body);
        self.completion.body.deinit();
        const retained = self.framed_query_buf;
        self.* = .{ .framed_query_buf = retained };
    }

    pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
        if (self.framed_query_buf.capacity != 0) {
            self.framed_query_buf.deinit(allocator);
        } else if (self.framed_query.len != 0) {
            allocator.free(self.framed_query);
        }
        if (self.response) |body| allocator.free(body);
        self.completion.body.deinit();
    }
};

pub fn allocQuery(allocator: std.mem.Allocator, dns_query: []const u8) ![]u8 {
    return dns_framing.allocFrame(allocator, dns_query) catch |err| switch (err) {
        error.PayloadTooLarge => error.QueryTooLarge,
        else => err,
    };
}

pub const WriteOutcome = union(enum) {
    wrote: usize,
    would_block_read,
    would_block_write,
};

pub const FlushResult = enum {
    done,
    blocked_read,
    blocked_write,
};

/// Coalesce small pipelined framed queries into a single stack buffer write.
pub fn flushInflightWrites(head: ?*RequestContext, context: anytype, comptime write_fn: anytype) !FlushResult {
    var batch: [2048]u8 = undefined;
    while (true) {
        var batch_len: usize = 0;
        var first_unsent: ?*RequestContext = null;
        var cursor = head;
        while (cursor) |req| : (cursor = req.pending_link.next) {
            const rem = req.framed_query[req.send_off..];
            if (rem.len == 0) continue;
            if (first_unsent == null) first_unsent = req;
            if (batch_len == 0 and rem.len > batch.len) {
                switch (try write_fn(context, rem)) {
                    .wrote => |n| {
                        req.send_off += n;
                        break;
                    },
                    .would_block_read => return .blocked_read,
                    .would_block_write => return .blocked_write,
                }
            }
            if (batch_len + rem.len > batch.len) break;
            @memcpy(batch[batch_len..][0..rem.len], rem);
            batch_len += rem.len;
        }
        if (first_unsent == null) return .done;
        if (batch_len == 0) continue;

        const n = switch (try write_fn(context, batch[0..batch_len])) {
            .wrote => |count| count,
            .would_block_read => return .blocked_read,
            .would_block_write => return .blocked_write,
        };
        var consumed = n;
        var apply = first_unsent;
        while (apply) |req| : (apply = req.pending_link.next) {
            if (consumed == 0) break;
            const rem_len = req.framed_query.len - req.send_off;
            if (rem_len == 0) continue;
            const step = @min(consumed, rem_len);
            req.send_off += step;
            consumed -= step;
        }
        if (n < batch_len) return .done;
    }
}

/// Owner-held framing buffer; incomplete frames stay in RequestContext across readiness turns.
/// One read can supply both the prefix and payload, or several pipelined responses.
pub const ResponseReader = struct {
    bytes: [16 * 1024]u8 = undefined,
    start: usize = 0,
    end: usize = 0,

    pub fn reset(self: *ResponseReader) void {
        self.start = 0;
        self.end = 0;
    }

    pub fn hasBuffered(self: *const ResponseReader) bool {
        return self.start != self.end;
    }

    pub fn readResponse(self: *ResponseReader, allocator: std.mem.Allocator, active: *RequestContext, context: anytype, comptime read: anytype) !void {
        while (true) {
            if (active.response_len_read == 2 and active.response == null) {
                const len = try dns_framing.readLengthPrefix(&active.response_len_buf);
                if (len == 0) return error.InvalidResponseLength;
                active.response = try allocator.alloc(u8, len);
            }
            if (active.response) |body| if (active.response_off == body.len) return;
            if (!self.hasBuffered()) {
                self.reset();
                self.end = try read(context, &self.bytes);
                if (self.end == 0) return error.ConnectionClosed;
            }
            const target = if (active.response_len_read < 2)
                active.response_len_buf[active.response_len_read..]
            else
                active.response.?[active.response_off..];
            const count = @min(target.len, self.end - self.start);
            @memcpy(target[0..count], self.bytes[self.start..][0..count]);
            self.start += count;
            if (active.response_len_read < 2) active.response_len_read += count else active.response_off += count;
        }
    }
};
