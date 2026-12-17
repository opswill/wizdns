// Owner-local stream changes and deadlines embedded in stable stream records.
const deadline_queue = @import("../../runtime/intrusive_deadline_queue.zig");

pub fn Schedule(comptime Stream: type) type {
    return struct {
        const Self = @This();
        deadlines: deadline_queue.Queue(Stream) = .{},
        changed_head: ?*Stream = null,
        changed_tail: ?*Stream = null,

        pub fn add(self: *Self, stream: *Stream) void {
            if (stream.deadline_ns) |deadline| {
                self.deadlines.upsert(stream, deadline, stream.token);
            } else self.deadlines.remove(stream);
        }

        pub fn remove(self: *Self, stream: *Stream) void {
            self.deadlines.remove(stream);
        }

        pub fn nextDeadline(self: *const Self) ?u64 {
            return if (self.deadlines.peek()) |entry| entry.deadline_link.deadline_ns else null;
        }

        pub fn mark(self: *Self, stream: *Stream) void {
            if (stream.change_queued) return;
            stream.change_queued = true;
            stream.changed_next = null;
            if (self.changed_tail) |tail| tail.changed_next = stream else self.changed_head = stream;
            self.changed_tail = stream;
        }

        pub fn pop(self: *Self) ?*Stream {
            const stream = self.changed_head orelse return null;
            self.changed_head = stream.changed_next;
            if (self.changed_head == null) self.changed_tail = null;
            stream.changed_next = null;
            stream.change_queued = false;
            return stream;
        }

        pub fn expire(self: *Self, client: anytype, now_ns: u64) void {
            while (self.deadlines.peek()) |entry| {
                if (now_ns < entry.deadline_link.deadline_ns) break;
                const stream = self.deadlines.pop().?;
                client.cancelAsync(stream);
                stream.failed = error.Timeout;
            }
        }

        pub fn clear(self: *Self) void {
            self.deadlines.clear();
            while (self.pop() != null) {}
        }
    };
}
