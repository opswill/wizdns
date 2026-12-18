// ingress/doh/stream/handoff.zig - typed handoff records for in-thread DoH stream protocol adoption.

const std = @import("std");
const query_mod = @import("../../../query/mod.zig");
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const platform = @import("../../../platform/mod.zig");

const dns_resolve = platform.compat.dns_resolve;

pub const ConnectionJob = struct {
    allocator: std.mem.Allocator,
    tls_session: TLSSession,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    peer_addr: dns_resolve.Address,
    conn_buf: std.ArrayList(u8),
    admission: ?*@import("../../../runtime/capacity.zig").Capacity = null,
};

/// Releases TLS, buffer, and admission ownership when the socket remains owned by StreamOwner.
pub fn cleanupAdoptedJob(job: ConnectionJob) void {
    var tls_session = job.tls_session;
    var conn_buf = job.conn_buf;

    conn_buf.deinit(job.allocator);
    tls_session.deinit();
    if (job.admission) |admission| admission.release();
}
