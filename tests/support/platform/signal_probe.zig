// Native signal observations and fault setup for portable lifecycle tests.
const std = @import("std");
const builtin = @import("builtin");
const compat = @import("wizdns").platform.compat;
const skip = @import("../core/skip.zig");

pub fn requireCallbacks() !void {
    if (builtin.os.tag == .windows) {
        return skip.withReason("native signal callbacks require POSIX signals");
    }
}

pub const Callback = if (builtin.os.tag == .windows) struct {
    pub fn current() !@This() {
        return error.SkipZigTest;
    }
    pub fn invoke(_: @This()) void {
        unreachable;
    }
} else struct {
    handler: *align(1) const fn (std.posix.SIG) callconv(.c) void,
    pub fn current() !@This() {
        var action: std.posix.Sigaction = undefined;
        std.posix.sigaction(.TERM, null, &action);
        return .{ .handler = action.handler.handler orelse return error.MissingSignalHandler };
    }
    pub fn invoke(self: @This()) void {
        self.handler(.TERM);
    }
};

pub fn alarm(seconds: c_uint) c_uint {
    if (builtin.os.tag == .windows) unreachable;
    return std.c.alarm(seconds);
}

pub fn pipeFlags(fd: compat.socket.socket_t) !struct { nonblocking: bool, close_on_exec: bool } {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const flags = std.c.fcntl(fd, std.posix.F.GETFD);
    const status = std.c.fcntl(fd, std.posix.F.GETFL);
    if (flags < 0 or status < 0) return error.DescriptorFlagsUnavailable;
    const nonblock: c_int = @backingInt(std.posix.O{ .NONBLOCK = true });
    return .{ .nonblocking = status & nonblock != 0, .close_on_exec = flags & std.posix.FD_CLOEXEC != 0 };
}

pub fn invokeWithFailedDiagnostic(callback: Callback) !bool {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const saved_stderr = std.c.dup(2);
    if (saved_stderr < 0) return error.DupFailed;
    defer _ = std.c.close(saved_stderr);
    const file = try std.Io.Dir.openFileAbsolute(std.testing.io, "/dev/null", .{});
    defer file.close(std.testing.io);
    if (std.c.dup2(file.handle, 2) < 0) return error.DupFailed;
    defer _ = std.c.dup2(saved_stderr, 2);
    const saved_errno = std.c._errno().*;
    defer std.c._errno().* = saved_errno;
    std.c._errno().* = @backingInt(std.posix.E.DOM);
    callback.invoke();
    const actual = std.c._errno().*;
    if (std.c.dup2(saved_stderr, 2) < 0) return error.DupFailed;
    return actual == @backingInt(std.posix.E.DOM);
}

pub fn stopPipeCapacity(fd: ?compat.socket.socket_t) !usize {
    if (builtin.os.tag == .windows) return skip.withReason("native signal callbacks require POSIX signals");
    const pipe_fd = fd orelse return error.MissingWakeup;
    if (builtin.os.tag == .linux) {
        const capacity = std.c.fcntl(pipe_fd, std.os.linux.F.GETPIPE_SZ);
        if (capacity <= 0) return error.PipeCapacityUnavailable;
        return @intCast(capacity);
    }
    // macOS/BSD pipes use a 64 KiB kernel buffer without F_GETPIPE_SZ.
    return 65536;
}

pub fn readStopByte(fd: compat.socket.socket_t) !isize {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var byte: [1]u8 = undefined;
    return std.c.read(fd, &byte, byte.len);
}

pub fn breakStopNotification() !void {
    if (builtin.os.tag == .windows) return requireCallbacks();
    // Let the broken pipe report EPIPE instead of terminating with SIGPIPE.
    const ignore: std.posix.Sigaction = .{ .handler = .{ .handler = std.posix.SIG.IGN }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.PIPE, &ignore, null);
    compat.socket.close(compat.signal.stopWakeupFd() orelse return error.MissingWakeup);
}

pub const WindowsAbort = struct {
    const Handler = ?*align(1) const fn (c_int) callconv(.c) void;
    extern "c" fn signal(sig: c_int, func: Handler) Handler;

    pub fn marker(_: c_int) callconv(.c) void {}

    pub fn replace(handler: Handler) !Handler {
        if (builtin.os.tag != .windows) return skip.withReason("requires Windows CRT signals");
        const old = signal(22, handler);
        if (@intFromPtr(old) == std.math.maxInt(usize)) return error.SignalHandlerInstallFailed;
        return old;
    }
};
