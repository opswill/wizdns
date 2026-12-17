// Native socket flag observations unavailable through the production socket interface.
const std = @import("std");
const builtin = @import("builtin");
const compat = @import("wizdns").platform.compat;
const socket = compat.socket;

const windows = struct {
    extern "kernel32" fn GetHandleInformation(handle: *anyopaque, flags: *u32) callconv(.winapi) i32;
};

pub fn expectOptions(fd: socket.socket_t, nonblocking: bool, close_on_exec: bool) !void {
    if (builtin.os.tag == .windows) {
        var flags: u32 = 0;
        if (windows.GetHandleInformation(@ptrFromInt(fd), &flags) == 0) return error.HandleInformationFailed;
        try std.testing.expectEqual(close_on_exec, flags & 1 == 0);
    } else {
        const status = std.posix.system.fcntl(fd, std.posix.F.GETFL, @as(c_int, 0));
        const flags = std.posix.system.fcntl(fd, std.posix.F.GETFD, @as(c_int, 0));
        try std.testing.expect(status >= 0 and flags >= 0);
        const nonblock: c_int = @backingInt(std.posix.O{ .NONBLOCK = true });
        try std.testing.expectEqual(nonblocking, status & nonblock != 0);
        try std.testing.expectEqual(close_on_exec, flags & std.posix.FD_CLOEXEC != 0);
    }
}

pub fn expectUnknownConnectError(code: c_int) !void {
    if (builtin.os.tag == .windows and code != 0) {
        try std.testing.expectError(error.ConnectFailed, socket.checkConnectErrorCode(code));
    }
}

/// Winsock exposes timeout and nonblocking receive as distinct native error codes.
pub fn expectReceiveMode(fd: socket.socket_t, nonblocking: bool) !void {
    if (builtin.os.tag != .windows) return;
    try socket.setRecvTimeoutMs(fd, 1);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(compat.winsock.SOCKET_ERROR, compat.winsock.recv(fd, &byte, 1, 0));
    try std.testing.expectEqual(if (nonblocking) compat.winsock.WinsockError.EWOULDBLOCK else compat.winsock.WinsockError.ETIMEDOUT, compat.winsock.lastError());
}
