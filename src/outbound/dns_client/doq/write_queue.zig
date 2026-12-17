// Owner-held writable streams and allocation-free send snapshots survive callback-driven list changes.
const std = @import("std");
const doq_io = @import("io.zig");
const Stream = @import("stream.zig").StreamContext;

pub const Queue = struct {
    list: std.DoublyLinkedList = .{},

    pub fn mark(self: *Queue, stream: *Stream) void {
        if (stream.write_pending) return;
        stream.write_pending = true;
        self.list.append(&stream.write_link);
    }

    pub fn remove(self: *Queue, stream: *Stream) void {
        if (!stream.write_pending) return;
        stream.write_pending = false;
        self.list.remove(&stream.write_link);
        stream.write_link = .{};
    }

    pub fn clear(self: *Queue) void {
        while (self.list.first) |node| self.remove(@alignCast(@fieldParentPtr("write_link", node)));
    }

    pub fn snapshot(self: *const Queue) Snapshot {
        var result: Snapshot = .{};
        var cursor = self.list.first;
        while (cursor) |node| : (cursor = node.next) result.append(@alignCast(@fieldParentPtr("write_link", node)));
        return result;
    }
};

/// The owning active-stream records must outlive the snapshot, including error unwinding.
pub const Snapshot = struct {
    head: ?*Stream = null,
    tail: ?*Stream = null,

    pub fn append(self: *Snapshot, stream: *Stream) void {
        std.debug.assert(stream.send_next == null);
        if (self.tail) |tail| tail.send_next = stream else self.head = stream;
        self.tail = stream;
    }

    pub fn pop(self: *Snapshot) ?*Stream {
        const stream = self.head orelse return null;
        self.head = stream.send_next;
        if (self.head == null) self.tail = null;
        stream.send_next = null;
        return stream;
    }

    pub fn clear(self: *Snapshot) void {
        while (self.pop() != null) {}
    }
};

pub fn send(client: anytype, connection: anytype, snapshot: *Snapshot) !void {
    while (snapshot.pop()) |stream| {
        if (stream.reaped or stream.failed != null or stream.canceled or stream.response_complete) {
            client.clearStreamWritePending(stream);
            continue;
        }
        if (connection.pending_packet.len == 0) doq_io.sendStreamData(connection, stream) catch |err| switch (err) {
            error.StreamClosed, error.WriteStreamFailed => {
                client.clearStreamWritePending(stream);
                if (!stream.reaped and stream.failed == null and !stream.canceled and !stream.response_complete) {
                    stream.failed = if (err == error.StreamClosed) error.ConnectionClosed else err;
                    client.noteStreamChanged(stream);
                }
                continue;
            },
            else => return err,
        };
        if (!stream.reaped and stream.failed == null and !stream.canceled and !stream.response_complete and stream.request_offset < stream.request_data.len) {
            client.markStreamWritePending(stream);
        } else client.clearStreamWritePending(stream);
    }
}
