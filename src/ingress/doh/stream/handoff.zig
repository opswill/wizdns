// ingress/doh/stream/handoff.zig - typed handoff records for DoH stream protocols.

const std = @import("std");
const query_mod = @import("../../../query/mod.zig");
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const platform = @import("../../../platform/mod.zig");

const compat_socket = platform.compat.socket;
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

pub fn cleanupConnectionJob(job: ConnectionJob, graceful_shutdown: bool) void {
    var tls_session = job.tls_session;
    var conn_buf = job.conn_buf;

    conn_buf.deinit(job.allocator);
    if (graceful_shutdown) {
        tls_session.shutdownGracefully() catch {};
    }
    tls_session.deinit();
    compat_socket.close(tls_session.socket_fd);
    if (job.admission) |admission| admission.release();
}

pub const Queue = @import("../../../runtime/shared_queue.zig").Queue(ConnectionJob);

pub const Target = struct {
    context: *anyopaque,
    submit_fn: *const fn (*anyopaque, ConnectionJob) anyerror!void,

    /// Success transfers TLS, socket and buffer ownership; on failure the caller retains them.
    pub fn submit(self: *Target, job: ConnectionJob) !void {
        try self.submit_fn(self.context, job);
    }
};

/// Final cleanup after publication stops; consumes TLS, socket and receive-buffer ownership.
pub fn drainConnectionQueue(queue: anytype) void {
    var jobs: [16]ConnectionJob = undefined;
    while (true) {
        const count = queue.drainTo(&jobs);
        if (count == 0) break;
        for (jobs[0..count]) |job| cleanupConnectionJob(job, false);
    }
}
