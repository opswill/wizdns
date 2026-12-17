// Datagram dirty work detaches one batch so callbacks schedule only future turns.
/// Detach one batch; callbacks may requeue popped records only for a later batch.
pub fn flushDirtyBatch(dirty: anytype, context: anytype, flush_connection: anytype) void {
    var batch = dirty.*;
    dirty.* = .{};
    while (batch.pop()) |conn| {
        conn.dirty_queued = false;
        flush_connection(context, conn);
    }
}
