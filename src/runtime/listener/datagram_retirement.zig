// Owner-only QUIC retirement candidates retain closed connections until references drain.
const std = @import("std");

pub fn Queue(comptime Connection: type) type {
    return struct {
        head: ?*Connection = null,
        tail: ?*Connection = null,

        /// Called once by markClosed; membership lasts until cleanup or clear.
        pub fn append(self: *@This(), conn: *Connection) void {
            std.debug.assert(conn.closed and conn.retirement_next == null);
            if (self.tail) |tail| tail.retirement_next = conn else self.head = conn;
            self.tail = conn;
        }

        /// Clear borrowed links before bulk connection destruction during shutdown.
        pub fn clear(self: *@This()) void {
            while (self.head) |conn| {
                self.head = conn.retirement_next;
                conn.retirement_next = null;
                conn.retirement_queue = null;
            }
            self.tail = null;
        }

        pub fn cleanup(self: *@This(), context: anytype, unregister: anytype, destroy: anytype) usize {
            var link = &self.head;
            var previous: ?*Connection = null;
            var removed: usize = 0;
            while (link.*) |conn| {
                if (conn.dirty_queued or conn.pending_packet.hasPending() or conn.pending_jobs.load(.acquire) != 0) {
                    previous = conn;
                    link = &conn.retirement_next;
                    continue;
                }
                link.* = conn.retirement_next;
                if (self.tail == conn) self.tail = previous;
                conn.retirement_next = null;
                conn.retirement_queue = null;
                unregister(context, conn);
                destroy(conn);
                removed += 1;
            }
            return removed;
        }
    };
}
