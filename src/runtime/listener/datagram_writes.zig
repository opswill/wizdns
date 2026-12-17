// Connections waiting for shared datagram socket writability without separate storage.

/// Connections remain stable until remove/clear; readiness queues owner work only.
pub fn Queue(comptime Connection: type) type {
    return struct {
        head: ?*Connection = null,
        tail: ?*Connection = null,

        pub fn update(self: *@This(), conn: *Connection) void {
            if (!conn.pending_packet.hasPending()) {
                self.remove(conn);
                return;
            }
            if (conn.write_wait_queued) return;
            conn.write_wait_queued = true;
            conn.write_wait_prev = self.tail;
            conn.write_wait_next = null;
            if (self.tail) |tail| tail.write_wait_next = conn else self.head = conn;
            self.tail = conn;
        }

        pub fn remove(self: *@This(), conn: *Connection) void {
            if (!conn.write_wait_queued) return;
            if (conn.write_wait_prev) |prev| prev.write_wait_next = conn.write_wait_next else self.head = conn.write_wait_next;
            if (conn.write_wait_next) |next| next.write_wait_prev = conn.write_wait_prev else self.tail = conn.write_wait_prev;
            conn.write_wait_queued = false;
            conn.write_wait_prev = null;
            conn.write_wait_next = null;
        }

        pub fn clear(self: *@This()) void {
            while (self.head) |conn| self.remove(conn);
        }

        pub fn hasPending(self: *const @This()) bool {
            return self.head != null;
        }

        pub fn notifyWritable(self: *@This()) void {
            var next = self.head;
            while (next) |conn| {
                next = conn.write_wait_next;
                if (conn.pending_packet.hasPending()) conn.requestFlush() else self.remove(conn);
            }
        }
    };
}
