// Intrusive QUIC connection deadlines and bounded poll timeout arithmetic.
const std = @import("std");
const platform = @import("../../platform/mod.zig");
const deadline_queue = @import("../intrusive_deadline_queue.zig");

/// Owner-only; connections must remain stable until remove or clear.
/// requestFlush queues work only; expiry is updated after that work is consumed.
pub fn Queue(comptime Connection: type) type {
    return struct {
        const Self = @This();
        heap: deadline_queue.Queue(Connection) = .{},

        pub fn update(self: *Self, conn: *Connection, deadline_ns: ?u64) void {
            if (!conn.closed) {
                if (deadline_ns) |deadline| {
                    if (deadline != std.math.maxInt(u64)) {
                        self.heap.upsert(conn, deadline, 0);
                        return;
                    }
                }
            }
            self.remove(conn);
        }

        pub fn remove(self: *Self, conn: *Connection) void {
            self.heap.remove(conn);
        }

        pub fn clear(self: *Self) void {
            self.heap.clear();
        }

        pub fn nextExpiry(self: *const Self) ?u64 {
            return if (self.heap.peek()) |entry| entry.deadline_link.deadline_ns else null;
        }

        /// Remove before notifying. Each due connection enters the dirty queue once;
        /// even a still-due connection must yield to the owner's next I/O turn.
        pub fn markExpired(self: *Self, now_ns: u64) void {
            while (self.heap.peek()) |entry| {
                if (entry.deadline_link.deadline_ns > now_ns) break;
                const conn = self.heap.pop().?;
                if (!conn.closed) conn.requestFlush();
            }
        }
    };
}

pub fn timeoutMsFromExpiry(now_ts: u64, expiry_ns: ?u64) i32 {
    const expiry = expiry_ns orelse return -1;
    if (expiry == std.math.maxInt(u64)) return -1;
    return platform.compat.time.pollTimeoutMs(expiry -| now_ts);
}
