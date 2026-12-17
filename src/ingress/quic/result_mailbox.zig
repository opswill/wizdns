// Reserved QUIC query results and upstream completions shared by DoQ and HTTP/3 owners.
const owner_mailbox = @import("../../runtime/owner_mailbox.zig");
const ResponseBody = @import("../../runtime/response_body.zig").ResponseBody;
const upstream_operation = @import("../../upstream/async_operation.zig");

pub const Outcome = enum { ok, drop, upstream_failure };
pub const UpstreamDelivery = struct {
    generation: u64,
    completion: upstream_operation.UpstreamCompletion,
    // Non-null for DoH3 (points to doh/request/execute.PendingOp); null for DoQ.
    doh_op: ?*anyopaque = null,
};
pub const Result = struct {
    // The pending job retains the connection until the owner consumes this result.
    conn: *anyopaque,
    stream_id: i64,
    request_id: [8]u8,
    outcome: Outcome = .drop,
    response_body: ResponseBody = .empty,
    upstream: ?UpstreamDelivery = null,
};
pub const Mailbox = owner_mailbox.Mailbox(noreturn, noreturn, Result, void);
