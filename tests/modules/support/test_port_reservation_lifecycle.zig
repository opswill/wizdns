// Checks that reserved fixture ports remain distinct and protect both transport namespaces until released.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const socket = compat.socket;
const port_reservation = @import("../../support/core/port_reservation.zig");
const reservations = @import("../../support/core/port_reservation.zig");

fn bind(port: u16, tcp: bool, reuse: bool) !socket.socket_t {
    const fd = try socket.socket(socket.AF.INET, if (tcp) socket.SOCK.STREAM else socket.SOCK.DGRAM, if (tcp) socket.IPPROTO.TCP else socket.IPPROTO.UDP);
    errdefer socket.close(fd);
    if (reuse) {
        const enabled: i32 = 1;
        try socket.setsockopt(fd, socket.SOL.SOCKET, socket.SO.REUSEADDR, std.mem.asBytes(&enabled));
    }
    const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    try socket.bind(fd, address.sockaddrConst(), address.getOsSockLen());
    return fd;
}

fn expectReserved(port: u16, tcp: bool, reuse: bool) !void {
    if (bind(port, tcp, reuse)) |fd| {
        socket.close(fd);
        return error.ExpectedReservedPort;
    } else |err| {
        if (!socket.isBindConflict(err)) return err;
    }
}

test "port reservations: only platform bind conflicts select another candidate" {
    try std.testing.expect(socket.isBindConflict(error.AddressInUse));
    for ([_]anyerror{ error.SystemResources, error.InvalidArgument, error.NetworkUnreachable }) |err|
        try std.testing.expect(!socket.isBindConflict(err));
}

test "port reservations: held namespaces reject binds and explicit release makes them available" {
    var ports = try reservations.reserve(3);
    defer for (&ports) |*port| port.deinit();
    for (ports, 0..) |port, i| {
        for (ports[0..i]) |prior| try std.testing.expect(prior.port != port.port);
        try std.testing.expect(try port_reservation.hasExclusiveBind(port.tcp.?));
        try std.testing.expect(try port_reservation.hasExclusiveBind(port.udp.?));
        for ([_]bool{ false, true }) |reuse| {
            try expectReserved(port.port, true, reuse);
            try expectReserved(port.port, false, reuse);
        }
    }
    ports[0].releaseUdp();
    const udp = try bind(ports[0].port, false, false);
    defer socket.close(udp);
    try expectReserved(ports[0].port, true, true);
    ports[0].deinit();
    const tcp = try bind(ports[0].port, true, false);
    defer socket.close(tcp);
}

test "port reservations: repeated fixture batches release both namespaces for rebinding" {
    for (0..128) |_| {
        var ports = try reservations.reserve(6);
        defer for (&ports) |*port| port.deinit();
        for (&ports, 0..) |*port, i| {
            for (ports[0..i]) |prior| try std.testing.expect(prior.port != port.port);
        }
        for (&ports) |*port| {
            const number = port.port;
            port.deinit();
            const tcp = try bind(number, true, false);
            defer socket.close(tcp);
            const udp = try bind(number, false, false);
            defer socket.close(udp);
        }
    }
}
