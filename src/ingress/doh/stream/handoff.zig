// Transfer TLS and connection admission to the selected HTTP handler.

const query_mod = @import("../../../query/mod.zig");
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const platform = @import("../../../platform/mod.zig");

const dns_resolve = platform.compat.dns_resolve;

pub const ConnectionJob = struct {
    tls_session: TLSSession,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    peer_addr: dns_resolve.Address,
    admission: ?*@import("../../../runtime/capacity.zig").Capacity = null,
};

/// Releases TLS and admission ownership when the socket remains owned by StreamOwner.
pub fn cleanupAdoptedJob(job: ConnectionJob) void {
    var tls_session = job.tls_session;
    tls_session.deinit();
    if (job.admission) |admission| admission.release();
}

pub fn rebind(loop: anytype, conn: anytype, slot: usize, tag: u8) !void {
    conn.owner_poller = loop;
    conn.socket_owned = false;
    errdefer loop.event_backend.unregister(slot);

    try loop.connections_index.add(conn);
    errdefer _ = loop.connections_index.remove(conn);
    try loop.event_backend.rebind(slot, conn.tls_session.socket_fd, conn, tag);
    conn.slot_index = slot;
    loop.all_conns.push(conn);
}
