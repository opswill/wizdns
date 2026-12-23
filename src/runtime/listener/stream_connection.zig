// Protocol-independent stream connection callbacks.

const platform = @import("../../platform/mod.zig");

const compat_poll = platform.compat.poll;
const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;

pub const PollInterest = packed struct(u8) {
    read: bool = false,
    write: bool = false,
    _reserved: u6 = 0,

    pub fn hasAny(self: PollInterest) bool {
        return switch (self) {
            .{} => false,
            else => true,
        };
    }

    pub fn none() PollInterest {
        return .{};
    }

    pub fn readable() PollInterest {
        return .{ .read = true };
    }

    pub fn writable() PollInterest {
        return .{ .write = true };
    }

    pub fn readWrite() PollInterest {
        return .{ .read = true, .write = true };
    }

    pub fn toPollEvents(self: PollInterest) i16 {
        var events: i16 = 0;
        if (self.read) events |= @as(i16, @intCast(compat_poll.POLL.IN));
        if (self.write) events |= @as(i16, @intCast(compat_poll.POLL.OUT));
        return events;
    }
};

pub const StreamCloseReason = enum {
    peer_eof,
    peer_hup,
    timeout,
    queue_full,
    read_error,
    write_error,
    protocol_error,
    internal_error,
    stopping,
    completed,
};

pub const StreamConnectionState = struct {
    socket_fd: compat_socket.socket_t,
    peer_addr: dns_resolve.Address,
    interest: PollInterest = PollInterest.readable(),
    deadline_ns: ?u64 = null,
    closed: bool = false,
};

pub const StreamConnectionVTable = struct {
    deinit: *const fn (ctx: *anyopaque, conn: *anyopaque) void,
    current_state: *const fn (ctx: *anyopaque, conn: *anyopaque) StreamConnectionState,
    drive_readable: *const fn (ctx: *anyopaque, conn: *anyopaque) anyerror!void,
    drive_writable: *const fn (ctx: *anyopaque, conn: *anyopaque) anyerror!void,
    start_close: *const fn (ctx: *anyopaque, conn: *anyopaque, reason: StreamCloseReason) void,
    is_fully_drained: *const fn (ctx: *anyopaque, conn: *anyopaque) bool,
};

/// Called after native retirement and the last protocol/query reference have ended.
pub fn destroy(conn: anytype) void {
    const allocator = conn.allocator;
    const admission = conn.admission;
    conn.deinitResources();
    allocator.destroy(conn);
    if (admission) |capacity| capacity.release();
}
