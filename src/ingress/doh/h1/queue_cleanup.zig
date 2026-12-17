// HTTP/1.1 queue draining and closed-connection cleanup helpers.

const stream_connection = @import("../../../runtime/listener/stream_connection.zig");
const compat = @import("../../../platform/compat/mod.zig");
const pending_request = @import("pending_request.zig");

pub fn finalizeClosedConn(conn: anytype) void {
    if (!conn.closed.load(.acquire)) return;
    if (conn.query_refs.load(.acquire) != 0) return;
    if (conn.reaped.swap(true, .acq_rel)) return;
    stream_connection.destroy(conn);
}

/// Final cleanup only after result publishers have finished.
pub fn drainResultQueue(
    comptime MailboxEvent: type,
    results: anytype,
) void {
    var drained: [16]MailboxEvent = undefined;
    while (true) {
        const count = results.drainTo(&drained);
        if (count == 0) break;
        for (drained[0..count]) |*event| {
            switch (event.payload) {
                .terminal => |*res| {
                    pending_request.finishPendingRequestQuery(res.conn);
                    if (@hasField(@TypeOf(res.*), "upstream")) {
                        if (res.upstream) |u| {
                            u.op.discardOnOwner(u.completion);
                            res.upstream = null;
                        }
                    }
                    res.result.deinit();
                    pending_request.destroyPendingRequest(res.conn, res.request);
                    finalizeClosedConn(res.conn);
                },
                .submit, .cancel => unreachable,
            }
            results.release(event.ticket) catch compat.process.terminateFailure();
        }
    }
}
