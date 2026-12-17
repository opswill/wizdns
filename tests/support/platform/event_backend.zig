// Native registration storage, fault injection and retirement fixtures for event regressions.
const std = @import("std");
const builtin = @import("builtin");
const compat = @import("wizdns").platform.compat;
const skip = @import("../core/skip.zig");

/// Standalone fixtures own the stable columns normally supplied by OwnerLoop.
pub fn BackendFixture(comptime Backend: type) type {
    return struct {
        const Storage = std.MultiArrayList(struct { registration: Backend.Record, selection: Backend.NativeRecord });
        allocator: std.mem.Allocator,
        storage: Storage,
        backend: Backend,

        pub fn deinit(self: *@This()) void {
            self.backend.deinit();
            self.storage.deinit(self.allocator);
        }
    };
}

pub fn initBackend(comptime Backend: type, allocator: std.mem.Allocator, capacity: usize) !BackendFixture(Backend) {
    const Fixture = BackendFixture(Backend);
    var storage = try Fixture.Storage.initCapacity(allocator, capacity);
    errdefer storage.deinit(allocator);
    storage.len = capacity;
    const columns = storage.slice();
    return .{
        .allocator = allocator,
        .storage = storage,
        .backend = try Backend.init(allocator, columns.items(.registration), columns.items(.selection), null),
    };
}

pub fn preparePollInput(backend: anytype) !void {
    if (backend.native.implementation == .poll) try backend.native.implementation.poll.prepareInput();
}

pub fn expectDetached(backend: anytype, token: u64) !void {
    var output: [1]compat.events.Event = undefined;
    for (0..8) |_| {
        const count = try backend.wait(&output, 100);
        if (count == 0) continue;
        try std.testing.expect(output[0] == .detached);
        try std.testing.expectEqual(token, output[0].detached);
        return;
    }
    return error.MissingRetirement;
}

/// DISABLE can leave one coalesced IOCP completion queued before the change.
pub fn expectDisabled(native: anytype) !void {
    var output: [2]compat.events.NativeEvent = undefined;
    if (builtin.os.tag == .windows) _ = try native.wait(&output, 0);
    try std.testing.expectEqual(@as(usize, 0), try native.wait(&output, 0));
}

fn unavailableNativeFaults() error{SkipZigTest} {
    return skip.withReason("native event fault injection requires Linux epoll or macOS kqueue descriptors");
}

pub fn requireNativeFaults() !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return unavailableNativeFaults();
}

pub fn expectWaitFailure(backend: anytype) !void {
    const expected_kind: compat.events.Kind = switch (builtin.os.tag) {
        .linux => .epoll,
        .macos => .kqueue,
        else => return unavailableNativeFaults(),
    };
    try std.testing.expectEqual(expected_kind, backend.info().kind);
    const original = backend.native.implementation.preferred.fd;
    backend.native.implementation.preferred.fd = -1;
    defer backend.native.implementation.preferred.fd = original;
    var output: [1]compat.events.Event = undefined;
    try std.testing.expectError(error.EventWaitFailed, backend.wait(&output, 0));
}

/// Register an unowned, hung-up native key to exercise the kernel translation boundary.
pub fn injectHangup(backend: anytype, key: usize) !compat.socket.socket_t {
    switch (builtin.os.tag) {
        .linux => {
            try std.testing.expectEqual(compat.events.Kind.epoll, backend.info().kind);
            var pipe: [2]c_int = undefined;
            if (std.c.pipe2(&pipe, .{ .NONBLOCK = true, .CLOEXEC = true }) != 0) return error.PipeFailed;
            errdefer compat.socket.close(pipe[0]);
            defer compat.socket.close(pipe[1]);
            var registration: std.c.epoll_event = .{ .events = std.os.linux.EPOLL.IN, .data = .{ .u64 = key } };
            if (std.c.epoll_ctl(backend.native.implementation.preferred.fd, std.os.linux.EPOLL.CTL_ADD, pipe[0], &registration) != 0) return error.RegistrationFailed;
            return pipe[0];
        },
        .macos => {
            try std.testing.expectEqual(compat.events.Kind.kqueue, backend.info().kind);
            var pipe: [2]c_int = undefined;
            if (std.c.pipe(&pipe) != 0) return error.PipeFailed;
            errdefer compat.socket.close(pipe[0]);
            defer compat.socket.close(pipe[1]);
            try compat.socket.setNonBlocking(pipe[0], true);
            try compat.socket.setCloseOnExec(pipe[0], true);
            var registration: std.c.Kevent = .{
                .ident = @intCast(pipe[0]),
                .filter = std.c.EVFILT.READ,
                .flags = std.c.EV.ADD | std.c.EV.CLEAR,
                .fflags = 0,
                .data = 0,
                .udata = key,
            };
            var empty: [0]std.c.Kevent = .{};
            if (std.c.kevent(backend.native.implementation.preferred.fd, @ptrCast(&registration), 1, &empty, 0, null) < 0) return error.RegistrationFailed;
            return pipe[0];
        },
        else => return unavailableNativeFaults(),
    }
}

pub fn expectInvalidPollInterest(fd: compat.socket.socket_t) !void {
    if (builtin.os.tag != .windows) return;
    var fds = [_]compat.poll.pollfd{.{ .fd = fd, .events = 0x4000, .revents = 0 }};
    try std.testing.expectError(error.InvalidArgument, compat.poll.poll(&fds, 0));
}
