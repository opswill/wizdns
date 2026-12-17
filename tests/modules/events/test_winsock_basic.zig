// Platform Winsock initialization, reference ownership and error decoding tests.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const winsock = compat.winsock;

test "platform.winsock: nested initialization retains usable sockets after releasing a reference" {
    try winsock.init();
    defer winsock.deinit();
    try winsock.init();
    winsock.deinit();

    const fd = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(fd);
}

test "platform.winsock: unnamed system error codes preserve their full signed value" {
    for ([_]c_int{ 0, 10093, 10050, 65536, -1 }) |code| {
        const err: winsock.WinsockError = @fromBackingInt(code);
        try std.testing.expectEqual(code, @backingInt(err));
        try @import("../../support/platform/event_socket.zig").expectUnknownConnectError(code);
    }
}

test "platform.winsock: WSADATA matches the pointer-width ABI" {
    try std.testing.expectEqual(@as(usize, 0), @offsetOf(winsock.WSADATA, "wVersion"));
    if (@sizeOf(usize) == 8) {
        try std.testing.expectEqual(@as(usize, 408), @sizeOf(winsock.WSADATA));
        try std.testing.expectEqual(@as(usize, 8), @offsetOf(winsock.WSADATA, "lpVendorInfo"));
        try std.testing.expectEqual(@as(usize, 16), @offsetOf(winsock.WSADATA, "szDescription"));
    } else {
        try std.testing.expectEqual(@as(usize, 400), @sizeOf(winsock.WSADATA));
        try std.testing.expectEqual(@as(usize, 396), @offsetOf(winsock.WSADATA, "lpVendorInfo"));
        try std.testing.expectEqual(@as(usize, 4), @offsetOf(winsock.WSADATA, "szDescription"));
    }
}
