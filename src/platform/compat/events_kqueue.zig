// BSD kqueue persistent readiness with per-filter mutation receipts and native user wakeup.
const std = @import("std");
const api = @import("events.zig");
const socket = @import("socket.zig");
pub const Native = struct {
    pub const kind: api.Kind = .kqueue;
    pub const supports_runtime_fallback = false;
    const bit_read_filter: usize = 1;
    const bit_write_filter: usize = 2;
    const bit_read_interest: usize = 4;
    fd: std.posix.fd_t,
    events: []std.c.Kevent,
    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Native {
        const fd = std.c.kqueue();
        if (fd < 0) return switch (std.posix.errno(fd)) {
            .NOSYS => error.UnsupportedEventBackend,
            else => error.EventBackendFailed,
        };
        errdefer socket.close(fd);
        try socket.setCloseOnExec(fd, true);
        var self: Native = .{ .fd = fd, .events = try allocator.alloc(std.c.Kevent, @min(capacity, api.MAX_BATCH_EVENTS)) };
        errdefer allocator.free(self.events);
        try self.applyChanges(&.{make(0, 0, std.c.EVFILT.USER, std.c.EV.ADD | std.c.EV.CLEAR)});
        return self;
    }
    pub fn deinit(self: *Native, allocator: std.mem.Allocator) void {
        socket.close(self.fd);
        allocator.free(self.events);
    }
    pub fn update(self: *Native, fd: socket.socket_t, key: usize, interest: api.Interest, state: *usize) !void {
        if (fd < 0) return error.InvalidSocket;
        const want_read_filter = interest.read or interest.terminal;
        const had_read_filter = state.* & bit_read_filter != 0;
        const had_read_interest = state.* & bit_read_interest != 0;
        // Read/write filters are persistent level-triggered to match epoll, IOCP and poll.
        // Terminal-only monitoring uses EV_CLEAR on EVFILT_READ so unread socket data cannot spin while reads are paused.
        const need_read_change = (had_read_filter != want_read_filter) or (had_read_filter and had_read_interest != interest.read);

        const want_write_filter = interest.write;
        const had_write_filter = state.* & bit_write_filter != 0;
        const need_write_change = had_write_filter != want_write_filter;

        var changes: [2]std.c.Kevent = undefined;
        var count: usize = 0;
        if (need_read_change) {
            const read_flags: u16 = if (!want_read_filter)
                std.c.EV.DELETE
            else if (interest.read)
                std.c.EV.ADD
            else
                std.c.EV.ADD | std.c.EV.CLEAR;
            changes[count] = make(@intCast(fd), key, std.c.EVFILT.READ, read_flags);
            count += 1;
        }
        if (need_write_change) {
            changes[count] = make(@intCast(fd), key, std.c.EVFILT.WRITE, if (want_write_filter) std.c.EV.ADD else std.c.EV.DELETE);
            count += 1;
        }
        if (count != 0) try self.applyChanges(changes[0..count]);
        if (want_read_filter) state.* |= bit_read_filter else state.* &= ~bit_read_filter;
        if (want_write_filter) state.* |= bit_write_filter else state.* &= ~bit_write_filter;
        if (interest.read) state.* |= bit_read_interest else state.* &= ~bit_read_interest;
    }
    pub fn remove(self: *Native, fd: socket.socket_t, key: usize, state: *usize) !bool {
        var changes: [2]std.c.Kevent = undefined;
        var count: usize = 0;
        if (state.* & bit_read_filter != 0) {
            changes[count] = make(@intCast(fd), key, std.c.EVFILT.READ, std.c.EV.DELETE);
            count += 1;
        }
        if (state.* & bit_write_filter != 0) {
            changes[count] = make(@intCast(fd), key, std.c.EVFILT.WRITE, std.c.EV.DELETE);
            count += 1;
        }
        if (count != 0) try self.applyChanges(changes[0..count]);
        state.* = 0;
        return true;
    }
    fn applyChanges(self: *Native, inputs: []const std.c.Kevent) !void {
        var events: [2]std.c.Kevent = undefined;
        var receipts: [2]std.c.Kevent = undefined;
        for (inputs, 0..) |input, i| {
            events[i] = input;
            events[i].flags |= std.c.EV.RECEIPT;
        }
        while (true) {
            const rc = std.c.kevent(self.fd, @ptrCast(&events), @intCast(inputs.len), @ptrCast(&receipts), @intCast(inputs.len), null);
            if (rc < 0) {
                if (std.posix.errno(rc) == .INTR) continue;
                return error.EventRegistrationFailed;
            }
            if (rc != @as(c_int, @intCast(inputs.len))) return error.EventRegistrationFailed;
            for (inputs, receipts[0..inputs.len]) |event, receipt| {
                if (receipt.ident != event.ident or receipt.filter != event.filter or receipt.flags & std.c.EV.ERROR == 0) {
                    return error.EventRegistrationFailed;
                }
                if (receipt.data != 0) {
                    if (event.filter == std.c.EVFILT.USER and
                        (receipt.data == @backingInt(std.posix.E.INVAL) or receipt.data == @backingInt(std.posix.E.NOSYS)))
                        return error.UnsupportedEventBackend;
                    return error.EventRegistrationFailed;
                }
            }
            return;
        }
    }
    pub fn wait(self: *Native, output: []api.NativeEvent, timeout_ms: i32) !usize {
        const capacity = @min(output.len, self.events.len);
        if (capacity == 0) return error.EmptyEventBuffer;
        const timeout: std.posix.timespec = .{ .sec = @divTrunc(@as(i64, timeout_ms), 1000), .nsec = @mod(@as(i64, timeout_ms), 1000) * std.time.ns_per_ms };
        var empty: [0]std.c.Kevent = .{};
        const rc = std.c.kevent(self.fd, &empty, 0, self.events.ptr, @intCast(capacity), if (timeout_ms < 0) null else &timeout);
        if (rc < 0) {
            if (std.posix.errno(rc) == .INTR) return 0;
            return error.EventWaitFailed;
        }
        for (self.events[0..@intCast(rc)], output[0..@intCast(rc)]) |event, *out| {
            const is_io_filter = event.filter == std.c.EVFILT.READ or event.filter == std.c.EVFILT.WRITE;
            const eof = event.flags & std.c.EV.EOF != 0;
            out.* = .{
                .key = @intCast(event.udata),
                .flags = .{
                    .read = event.filter == std.c.EVFILT.READ,
                    .write = event.filter == std.c.EVFILT.WRITE,
                    .terminal = eof,
                    // BSD/macOS kqueue reports async socket errors via EV_EOF with errno in fflags.
                    .failed = (event.flags & std.c.EV.ERROR != 0) or (is_io_filter and eof and event.fflags != 0),
                },
            };
        }
        return @intCast(rc);
    }
    pub fn wake(self: *Native) !void {
        var event = make(0, 0, std.c.EVFILT.USER, 0);
        event.fflags = std.c.NOTE.TRIGGER;
        self.applyChanges(&.{event}) catch return error.EventWakeFailed;
    }
    fn make(fd: usize, key: usize, filter_kind: i16, flags: u16) std.c.Kevent {
        return .{ .ident = fd, .filter = filter_kind, .flags = flags, .fflags = 0, .data = 0, .udata = key };
    }
};
