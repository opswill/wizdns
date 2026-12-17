// SOCKS5 command reply validation shared by blocking and asynchronous clients.

const std = @import("std");
const address = @import("wizdns").internals.transport.socks5_address;

test "transport.socks5: command reply headers validate all fields" {
    const cases = [_]struct { header: [4]u8, err: ?anyerror }{
        .{ .header = .{ 5, 0, 0, 1 }, .err = null },
        .{ .header = .{ 5, 0, 0, 3 }, .err = null },
        .{ .header = .{ 5, 0, 0, 4 }, .err = null },
        .{ .header = .{ 4, 0, 0, 1 }, .err = error.InvalidSocks5Version },
        .{ .header = .{ 5, 1, 0, 1 }, .err = error.Socks5CommandFailed },
        .{ .header = .{ 5, 0, 1, 1 }, .err = error.InvalidSocks5Reply },
        .{ .header = .{ 5, 0, 255, 3 }, .err = error.InvalidSocks5Reply },
        .{ .header = .{ 5, 0, 0, 0 }, .err = error.UnsupportedSocks5Atyp },
        .{ .header = .{ 5, 0, 0, 255 }, .err = error.UnsupportedSocks5Atyp },
    };
    for (cases) |case| {
        if (case.err) |err| {
            try std.testing.expectError(err, address.parseReplyHeader(&case.header));
        } else {
            try std.testing.expectEqual(case.header[3], try address.parseReplyHeader(&case.header));
        }
    }
}

test "transport.socks5: both reply readers reject a nonzero reserved byte" {
    const wizdns = @import("wizdns");
    const socks5 = wizdns.internals.transport.socks5;
    const socket = wizdns.platform.compat.socket;
    const net = wizdns.platform.compat.net;
    const dns_resolve = wizdns.platform.compat.dns_resolve;
    for ([_]bool{ false, true }) |asynchronous| {
        var local = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        const listener = try socket.socket(local.family(), socket.SOCK.STREAM, socket.IPPROTO.TCP);
        defer socket.close(listener);
        try socket.bind(listener, local.sockaddrConst(), local.getOsSockLen());
        try socket.listen(listener, 1);
        try socket.getsockname(listener, local.sockaddrMut(), &local.len);
        var negotiation = socks5.AsyncNegotiation.initResolved(.{
            .address = "127.0.0.1",
            .port = local.getPort(),
        }, dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53), local);
        defer negotiation.deinit();
        try std.testing.expectEqual(.pending, try negotiation.drive(false, false));
        try net.waitReadable(listener, 1000);
        const peer = try socket.acceptNonBlockingCloseOnExec(listener, null, null);
        defer socket.close(peer);
        const fd = negotiation.socketFd().?;
        try net.waitWritable(fd, 1000);
        const deadline = net.makeDeadlineNs(1000);
        if (asynchronous) {
            try std.testing.expectEqual(.pending, try negotiation.drive(false, true));
            var greeting: [3]u8 = undefined;
            try address.recvExact(peer, &greeting, deadline);
            try address.sendAll(peer, &.{ 5, 0 }, deadline);
        }
        try address.sendAll(peer, &.{ 5, 0, 1, 1, 127, 0, 0, 1, 0, 53 }, deadline);
        if (asynchronous) {
            // The greeting and command replies may arrive in separate readiness
            // turns; drive until the reserved byte is decoded or the peer closes.
            while (true) {
                if (negotiation.drive(true, false)) |state| {
                    try std.testing.expectEqual(.pending, state);
                    try net.waitSocketUntil(fd, @intCast(wizdns.platform.compat.poll.POLL.IN), deadline);
                } else |err| {
                    try std.testing.expectEqual(error.InvalidSocks5Reply, err);
                    break;
                }
            }
        } else {
            try net.waitReadable(fd, 1000);
            try std.testing.expectError(error.InvalidSocks5Reply, address.readReplyAndDiscardBound(fd, deadline));
        }
    }
}
