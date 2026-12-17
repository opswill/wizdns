// Verifies socket creation options against native descriptor state.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const socket = compat.socket;
const native = @import("../../support/platform/event_socket.zig");

test "event sockets: TCP and UDP creation preserve blocking and close-on-exec options" {
    for ([_]u32{ socket.SOCK.STREAM, socket.SOCK.DGRAM }, [_]u32{ socket.IPPROTO.TCP, socket.IPPROTO.UDP }) |kind, protocol| {
        for ([_]bool{ false, true }) |nonblocking| {
            for ([_]bool{ false, true }) |close_on_exec| {
                const fd = try socket.socketWithOptions(socket.AF.INET, kind, protocol, .{
                    .nonblocking = nonblocking,
                    .close_on_exec = close_on_exec,
                });
                defer socket.close(fd);
                try native.expectOptions(fd, nonblocking, close_on_exec);
                if (kind == socket.SOCK.DGRAM) {
                    var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
                    try socket.bind(fd, address.sockaddrConst(), address.getOsSockLen());
                    try native.expectReceiveMode(fd, nonblocking);
                }
                try socket.setCloseOnExec(fd, !close_on_exec);
                try native.expectOptions(fd, nonblocking, !close_on_exec);
                try socket.setCloseOnExec(fd, close_on_exec);
                try native.expectOptions(fd, nonblocking, close_on_exec);
            }
        }
    }
}

test "event sockets: IP addresses retain native sockaddr lengths" {
    const address = @import("wizdns").platform.compat.dns_resolve;
    const ip4 = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    const ip6 = address.initIp6(.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 0, 0, 0);
    try std.testing.expectEqual(socket.AF.INET, ip4.family());
    try std.testing.expectEqual(socket.AF.INET6, ip6.family());
    if (@hasField(socket.sockaddr, "len")) {
        try std.testing.expectEqual(ip4.getOsSockLen(), ip4.sockaddrConst().len);
        try std.testing.expectEqual(ip6.getOsSockLen(), ip6.sockaddrConst().len);
    }
}

test "event sockets: accepted options override listener modes" {
    for ([_]bool{ false, true }) |listener_nonblocking| {
        var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        const listener = try socket.socketWithOptions(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP, .{ .nonblocking = listener_nonblocking });
        defer socket.close(listener);
        try socket.bind(listener, address.sockaddrConst(), address.getOsSockLen());
        try socket.listen(listener, 1);
        try socket.getsockname(listener, address.sockaddrMut(), &address.len);
        for ([_]bool{ false, true }) |nonblocking| {
            for ([_]bool{ false, true }) |close_on_exec| {
                const peer = try socket.socket(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
                defer socket.close(peer);
                try socket.connect(peer, address.sockaddrConst(), address.getOsSockLen());
                try compat.net.waitReadable(listener, 1000);
                const fd = try socket.acceptWithOptions(listener, null, null, .{ .nonblocking = nonblocking, .close_on_exec = close_on_exec });
                defer socket.close(fd);
                try native.expectOptions(fd, nonblocking, close_on_exec);
                try native.expectReceiveMode(fd, nonblocking);
            }
        }
    }
}
