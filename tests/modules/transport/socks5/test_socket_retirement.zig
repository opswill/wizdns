// SOCKS5 control and datagram ownership survives delayed event-owner retirement.
const std = @import("std");
const wizdns = @import("wizdns");
const socks5 = wizdns.internals.transport.socks5;
const socket = wizdns.platform.compat.socket;
const addresses = wizdns.platform.compat.dns_resolve;

const Retired = struct {
    fds: [2]socket.socket_t = undefined,
    count: usize = 0,

    fn reject(context: *anyopaque, fd: socket.socket_t) bool {
        _ = accept(context, fd);
        return false;
    }

    fn accept(context: *anyopaque, fd: socket.socket_t) bool {
        const self: *@This() = @ptrCast(@alignCast(context));
        std.debug.assert(self.count < self.fds.len);
        self.fds[self.count] = fd;
        self.count += 1;
        return true;
    }
};

fn boundSocket(datagram: bool) !socket.socket_t {
    const addr = addresses.initIp4(.{ 127, 0, 0, 1 }, 0);
    const fd = try socket.socket(addr.family(), if (datagram) socket.SOCK.DGRAM else socket.SOCK.STREAM, if (datagram) socket.IPPROTO.UDP else socket.IPPROTO.TCP);
    errdefer socket.close(fd);
    try socket.bind(fd, addr.sockaddrConst(), addr.getOsSockLen());
    return fd;
}

fn expectOpen(fd: socket.socket_t) !void {
    var addr = addresses.initIp4(.{ 127, 0, 0, 1 }, 0);
    try socket.getsockname(fd, addr.sockaddrMut(), &addr.len);
}

fn negotiation(fd: socket.socket_t) socks5.AsyncNegotiation {
    const addr = addresses.initIp4(.{ 127, 0, 0, 1 }, 1080);
    var setup = socks5.AsyncNegotiation.initResolved(.{ .address = "127.0.0.1", .port = 1080 }, addr, addr);
    setup.sockfd = fd;
    setup.phase = .connected;
    return setup;
}

test "SOCKS5 negotiation relinquishes close to its event owner exactly once" {
    const fd = try boundSocket(false);
    defer socket.close(fd);
    var retired: Retired = .{};
    var setup = negotiation(fd);
    setup.socket_retirement = .{ .context = &retired, .retire_fn = Retired.accept };
    setup.deinit();
    setup.deinit();
    try std.testing.expectEqual(@as(usize, 1), retired.count);
    try std.testing.expectEqual(fd, retired.fds[0]);
    try std.testing.expect(setup.socketFd() == null);
    try expectOpen(fd);
}

test "SOCKS5 takeSocket transfers ownership without requesting retirement" {
    const fd = try boundSocket(false);
    defer socket.close(fd);
    var retired: Retired = .{};
    var setup = negotiation(fd);
    setup.socket_retirement = .{ .context = &retired, .retire_fn = Retired.accept };
    try std.testing.expectEqual(fd, try setup.takeSocket());
    setup.deinit();
    try std.testing.expectEqual(@as(usize, 0), retired.count);
    try expectOpen(fd);
}

test "SOCKS5 association retires both sockets during setup and after setup" {
    for ([_]bool{ false, true }) |pending| {
        const control = try boundSocket(false);
        defer socket.close(control);
        const datagram = try boundSocket(true);
        defer socket.close(datagram);
        const addr = addresses.initIp4(.{ 127, 0, 0, 1 }, 53);
        var retired: Retired = .{};
        var assoc: socks5.UdpAssociate = .{
            .control_fd = control,
            .udp_fd = datagram,
            .relay_addr = addr,
            .target_addr = addr,
            .setup = if (pending) negotiation(control) else null,
            .allocator = std.testing.allocator,
            .udp_buf = try std.testing.allocator.alloc(u8, 32),
        };
        assoc.bindRetirement(.{ .context = &retired, .retire_fn = Retired.accept });
        assoc.deinit();
        try std.testing.expectEqual(@as(usize, 2), retired.count);
        try std.testing.expectEqual(datagram, retired.fds[0]);
        try std.testing.expectEqual(control, retired.fds[1]);
        try std.testing.expect(assoc.udp_buf == null);
        try std.testing.expect(assoc.setup == null);
        try expectOpen(control);
        try expectOpen(datagram);
    }
}

test "SOCKS5 negotiation closes locally when no owner adopts its socket" {
    for ([_]bool{ false, true }) |has_sink| {
        const fd = try boundSocket(false);
        var retired: Retired = .{};
        var setup = negotiation(fd);
        if (has_sink) setup.socket_retirement = .{ .context = &retired, .retire_fn = Retired.reject };
        setup.deinit();
        try std.testing.expectEqual(@as(usize, if (has_sink) 1 else 0), retired.count);
        var addr = addresses.initIp4(.{ 127, 0, 0, 1 }, 0);
        try std.testing.expectError(error.GetSockNameFailed, socket.getsockname(fd, addr.sockaddrMut(), &addr.len));
        setup.deinit();
    }
}
