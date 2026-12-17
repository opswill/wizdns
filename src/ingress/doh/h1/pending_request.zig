// HTTP/1 pending request lifecycle helpers.

const std = @import("std");
const compat = @import("../../../platform/compat/mod.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const async_query_types = @import("../../../runtime/async_query_types.zig");
const request_limits = @import("../request_limits.zig");
const response_headers = @import("../response/headers.zig");

const QueryResult = runtime_common.query_result.QueryResult;
const CancelFlag = async_query_types.CancelFlag;

pub fn PendingRequest(comptime ConnectionState: type, comptime Receiver: type) type {
    return struct {
        conn: *ConnectionState,
        receiver: ?Receiver = null,
        request_id: [8]u8,
        keep_alive: bool,
        cancel_requested: *CancelFlag,
        get_decode_inline: [request_limits.INLINE_GET_DECODE_BYTES]u8 = undefined,
        response_status: u16 = 200,
        response_content_type: []const u8 = response_headers.DNS_MESSAGE_CONTENT_TYPE,
        response_result: QueryResult = .{},
        response_ready: bool = false,
        response_drop: bool = false,

        pub fn deinit(self: *@This()) void {
            std.debug.assert(self.receiver == null);
            self.cancel_requested.release();
            self.response_result.deinit();
        }
    };
}

pub fn destroyPendingRequest(conn: anytype, req: anytype) void {
    if (conn.pending_requests.remove(req)) {
        req.deinit();
        conn.allocator.destroy(req);
    }
}

pub fn popHeadPendingRequest(conn: anytype) @TypeOf(conn.pending_requests.popHead()) {
    return conn.pending_requests.popHead();
}

pub fn popTailPendingRequest(conn: anytype) @TypeOf(conn.pending_requests.popTail()) {
    return conn.pending_requests.popTail();
}

pub fn finishPendingRequestQuery(conn: anytype) void {
    _ = conn.query_refs.fetchSub(1, .acq_rel);
    conn.runtime.finishInflightQuery();
}

pub fn cancelPendingRequests(conn: anytype) void {
    var idx = conn.pending_requests.headOffset();
    while (idx < conn.pending_requests.items.items.len) : (idx += 1) {
        conn.pending_requests.items.items[idx].cancel_requested.cancel();
    }
}

pub fn createPendingRequest(
    comptime Request: type,
    conn: anytype,
    request_id: [8]u8,
    keep_alive: bool,
) !*Request {
    const pending = try conn.allocator.create(Request);
    errdefer conn.allocator.destroy(pending);
    const cancel_flag = try CancelFlag.create(conn.allocator, false);
    pending.* = .{
        .conn = conn,
        .request_id = request_id,
        .keep_alive = keep_alive,
        .cancel_requested = cancel_flag,
    };
    return pending;
}

pub fn appendPendingRequest(conn: anytype, pending: anytype) !void {
    try conn.pending_requests.append(conn.allocator, pending);
}

pub fn pendingRequestCount(conn: anytype) usize {
    return conn.pending_requests.count();
}

pub fn headPendingRequest(conn: anytype) @TypeOf(conn.pending_requests.peek()) {
    return conn.pending_requests.peek();
}

/// Owner-only rollback when execution did not publish a completion.
pub fn abandonReceiver(loop: anytype, req: anytype) void {
    var receiver = req.receiver.?;
    req.receiver = null;
    const ticket = receiver.ticket;
    receiver.deinit();
    loop.results.abandon(ticket) catch compat.process.terminateFailure();
}
