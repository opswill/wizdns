// QUIC channels preserve direct and SOCKS5 sockets until their owner completes retirement.
const std = @import("std");
const wizdns = @import("wizdns");
const channel = wizdns.internals.outbound.dns_client.quic_udp_channel;
const socket = wizdns.platform.compat.socket;
const addresses = wizdns.platform.compat.dns_resolve;

const Retired = struct {
    fds: [2]socket.socket_t = undefined,
    count: usize = 0,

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

test "QUIC direct channel delegates close without invalidating its adopted socket" {
    const fd = try boundSocket(true);
    defer socket.close(fd);
    var retired: Retired = .{};
    var owner: channel.Channel = .{ .socket = fd, .proxy_assoc = null, .local_addr = addresses.initIp4(.{ 127, 0, 0, 1 }, 0) };
    owner.bindRetirement(.{ .context = &retired, .retire_fn = Retired.accept });
    owner.deinit();
    try std.testing.expectEqual(@as(usize, 1), retired.count);
    try std.testing.expectEqual(fd, retired.fds[0]);
    try expectOpen(fd);
}

test "QUIC proxied channel retires control and datagram once without closing twice" {
    const datagram = try boundSocket(true);
    defer socket.close(datagram);
    const control = try boundSocket(false);
    defer socket.close(control);
    const addr = addresses.initIp4(.{ 127, 0, 0, 1 }, 53);
    var retired: Retired = .{};
    var owner: channel.Channel = .{
        .socket = datagram,
        .proxy_assoc = .{ .control_fd = control, .udp_fd = datagram, .relay_addr = addr, .target_addr = addr },
        .local_addr = addr,
    };
    owner.bindRetirement(.{ .context = &retired, .retire_fn = Retired.accept });
    owner.deinit();
    try std.testing.expectEqual(@as(usize, 2), retired.count);
    try std.testing.expectEqual(datagram, retired.fds[0]);
    try std.testing.expectEqual(control, retired.fds[1]);
    try expectOpen(control);
    try expectOpen(datagram);
}
