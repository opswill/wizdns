// Linux persistent level-triggered epoll backend and native eventfd wakeup.
const std = @import("std");
const api = @import("events.zig");
const socket = @import("socket.zig");
const linux = std.os.linux;
pub const Native = struct {
    pub const kind: api.Kind = .epoll;
    pub const supports_runtime_fallback = false;
    fd: std.posix.fd_t,
    wake_fd: std.posix.fd_t,
    events: []std.c.epoll_event,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Native {
        const fd = std.c.epoll_create1(linux.EPOLL.CLOEXEC);
        if (fd < 0) return switch (std.posix.errno(fd)) {
            .NOSYS => error.UnsupportedEventBackend,
            else => error.EventBackendFailed,
        };
        errdefer socket.close(fd);
        const result = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
        switch (linux.errno(result)) {
            .SUCCESS => {},
            .NOSYS => return error.UnsupportedEventBackend,
            else => return error.EventBackendFailed,
        }
        const wake_fd: std.posix.fd_t = @intCast(result);
        errdefer socket.close(wake_fd);
        var event: std.c.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .u64 = 0 } };
        if (std.c.epoll_ctl(fd, linux.EPOLL.CTL_ADD, wake_fd, &event) < 0) return error.EventBackendFailed;
        return .{ .fd = fd, .wake_fd = wake_fd, .events = try allocator.alloc(std.c.epoll_event, @min(capacity, api.MAX_BATCH_EVENTS)) };
    }
    pub fn deinit(self: *Native, allocator: std.mem.Allocator) void {
        socket.close(self.fd);
        socket.close(self.wake_fd);
        allocator.free(self.events);
    }
    pub fn update(self: *Native, fd: socket.socket_t, key: usize, interest: api.Interest, state: *usize) !void {
        var flags: u32 = 0;
        if (interest.read) flags |= linux.EPOLL.IN;
        if (interest.write) flags |= linux.EPOLL.OUT;
        if (interest.terminal) flags |= linux.EPOLL.RDHUP;
        if (flags == 0 and state.* != 0) {
            _ = try self.remove(fd, key, state);
            return;
        }
        var event: std.c.epoll_event = .{ .events = flags, .data = .{ .u64 = key } };
        if (std.c.epoll_ctl(self.fd, if (state.* == 0) linux.EPOLL.CTL_ADD else linux.EPOLL.CTL_MOD, fd, &event) < 0) return error.EventRegistrationFailed;
        state.* = 1;
        // Validate initial admission, then suspend: epoll reports HUP even with events=0.
        if (flags == 0) _ = try self.remove(fd, key, state);
    }
    pub fn remove(self: *Native, fd: socket.socket_t, key: usize, state: *usize) !bool {
        _ = key;
        if (state.* != 0) {
            if (std.c.epoll_ctl(self.fd, linux.EPOLL.CTL_DEL, fd, null) < 0) return error.EventRemovalFailed;
            state.* = 0;
        }
        return true;
    }
    pub fn wait(self: *Native, output: []api.NativeEvent, timeout_ms: i32) !usize {
        const capacity = @min(output.len, self.events.len);
        if (capacity == 0) return error.EmptyEventBuffer;
        const rc = std.c.epoll_wait(self.fd, self.events.ptr, @intCast(capacity), timeout_ms);
        if (rc < 0) {
            if (std.posix.errno(rc) == .INTR) return 0;
            return error.EventWaitFailed;
        }
        for (self.events[0..@intCast(rc)], output[0..@intCast(rc)]) |event, *out| {
            if (event.data.u64 == 0) try self.drain();
            out.* = .{ .key = @intCast(event.data.u64), .flags = .{
                .read = event.events & linux.EPOLL.IN != 0,
                .write = event.events & linux.EPOLL.OUT != 0,
                .terminal = event.events & (linux.EPOLL.HUP | linux.EPOLL.RDHUP) != 0,
                .failed = event.events & linux.EPOLL.ERR != 0,
            } };
        }
        return @intCast(rc);
    }
    pub fn wake(self: *Native) !void {
        const one: u64 = 1;
        while (true) {
            const rc = linux.write(self.wake_fd, @ptrCast(&one), 8);
            switch (linux.errno(rc)) {
                .SUCCESS, .AGAIN => return,
                .INTR => continue,
                else => return error.EventWakeFailed,
            }
        }
    }
    fn drain(self: *Native) !void {
        var value: u64 = undefined;
        while (true) {
            const rc = linux.read(self.wake_fd, @ptrCast(&value), 8);
            switch (linux.errno(rc)) {
                .SUCCESS, .AGAIN => return,
                .INTR => continue,
                else => return error.EventWakeFailed,
            }
        }
    }
};
