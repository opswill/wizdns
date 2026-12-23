// Checks datagram error consistency and resetting socket I/O timeouts.
const std = @import("std");
const builtin = @import("builtin");
const compat = @import("wizdns").platform.compat;
const socket = compat.socket;
const net = compat.net;

fn timeoutMs(fd: socket.socket_t, option: u32) !u64 {
    if (builtin.os.tag == .windows) {
        var value: u32 = undefined;
        var len: socket.socklen_t = @sizeOf(u32);
        try socket.getsockopt(fd, socket.SOL.SOCKET, option, std.mem.asBytes(&value), &len);
        return value;
    }
    var value: socket.timeval = undefined;
    var len: socket.socklen_t = @sizeOf(socket.timeval);
    try socket.getsockopt(fd, socket.SOL.SOCKET, option, std.mem.asBytes(&value), &len);
    return @as(u64, @intCast(value.sec)) * 1000 + @as(u64, @intCast(value.usec)) / 1000;
}

test "platform.net: connect wait preserves refusal from a released port" {
    const addr = try @import("../../support/core/port_reservation.zig").releasedTcpAddress();
    const fd = try socket.socketNonBlockingCloseOnExec(addr.family(), socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(fd);
    socket.connect(fd, addr.sockaddrConst(), addr.len) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        error.ConnectionRefused => return,
        else => return err,
    };
    // Windows may retry a refused SYN for several seconds before reporting failure.
    try std.testing.expectError(error.ConnectionRefused, net.waitConnect(fd, net.makeDeadlineNs(5000)));
}

test "platform.net: readable wait preserves buffered bytes and orderly EOF" {
    for ([_][]const u8{ "", "before-fin" }) |payload| {
        const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
        defer socket.close(pair.local);
        var peer_open = true;
        defer if (peer_open) socket.close(pair.peer);
        if (payload.len != 0) try std.testing.expectEqual(payload.len, try net.send(pair.peer, payload, 0));
        socket.close(pair.peer);
        peer_open = false;
        var received: [32]u8 = undefined;
        var offset: usize = 0;
        while (true) {
            try net.waitReadable(pair.local, 1000);
            const count = try net.recv(pair.local, received[offset..], 0);
            if (count == 0) break;
            offset += count;
            try std.testing.expect(offset <= payload.len);
        }
        try std.testing.expectEqualStrings(payload, received[0..offset]);
        try net.waitReadable(pair.local, 0);
        try std.testing.expectEqual(@as(usize, 0), try net.recv(pair.local, &received, 0));
    }
}

test "platform.net: oversized datagrams report MessageTooLarge on every send path" {
    const fd = try socket.socket(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(fd);
    var addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try socket.bind(fd, addr.sockaddrConst(), addr.len);
    try socket.getsockname(fd, addr.sockaddrMut(), &addr.len);
    try socket.connect(fd, addr.sockaddrConst(), addr.len);
    const payload = try std.testing.allocator.alloc(u8, 65536);
    defer std.testing.allocator.free(payload);
    @memset(payload, 0);
    try std.testing.expectError(error.MessageTooLarge, net.send(fd, payload, 0));
    try std.testing.expectError(error.MessageTooLarge, net.sendto(fd, payload, 0, addr.sockaddrConst(), addr.len));
    try std.testing.expectError(error.MessageTooLarge, net.sendmsgConnected(fd, payload, 0));
    try std.testing.expectError(error.MessageTooLarge, net.sendmsgTo(fd, payload, 0, addr.sockaddrConst(), addr.len));
    var connected = @as([2]net.SendMsgConnectedBatchItem, @splat(.{ .buffer = payload }));
    var addressed = @as([2]net.SendMsgBatchItem, @splat(.{ .buffer = payload, .addr = addr.sockaddrConst(), .addrlen = addr.len }));
    for ([_]usize{ 1, 2 }) |count| {
        try std.testing.expectError(error.MessageTooLarge, net.sendmmsgConnectedBatch(fd, connected[0..count], 0));
        try std.testing.expectError(error.MessageTooLarge, net.sendmmsgToBatch(fd, addressed[0..count], 0));
    }
    try std.testing.expectEqual(@as(usize, 1), try net.send(fd, "x", 0));
    try net.waitReadable(fd, 1000);
    var received: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try net.recv(fd, &received, 0));
    try std.testing.expectEqualStrings("x", &received);
}

test "platform.socket: zero clears existing send and receive timeouts" {
    const fd = try socket.socket(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(fd);
    try socket.setRecvTimeoutMs(fd, 1000);
    try std.testing.expectEqual(@as(u64, 0), try timeoutMs(fd, socket.SO.SNDTIMEO));
    try socket.setSendTimeoutMs(fd, 1000);
    for ([_]u32{ socket.SO.RCVTIMEO, socket.SO.SNDTIMEO }) |option| {
        try std.testing.expect((try timeoutMs(fd, option)) >= 1000);
    }
    try socket.setRecvTimeoutMs(fd, 0);
    try std.testing.expect((try timeoutMs(fd, socket.SO.SNDTIMEO)) >= 1000);
    try socket.setSendTimeoutMs(fd, 0);
    for ([_]u32{ socket.SO.RCVTIMEO, socket.SO.SNDTIMEO }) |option| {
        try std.testing.expectEqual(@as(u64, 0), try timeoutMs(fd, option));
    }
}

test "platform.socket: buffer size setters and normalized getters round-trip on UDP sockets" {
    const fd = try socket.socket(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(fd);

    try socket.setRecvBufferBytes(fd, 64 * 1024);
    try socket.setSendBufferBytes(fd, 64 * 1024);
    const recv_small = try socket.getRecvBufferBytes(fd);
    const send_small = try socket.getSendBufferBytes(fd);
    try std.testing.expect(recv_small >= 64 * 1024);
    try std.testing.expect(send_small >= 64 * 1024);

    try socket.setRecvBufferBytes(fd, 4 * 1024 * 1024);
    try socket.setSendBufferBytes(fd, 4 * 1024 * 1024);
    const recv_large = try socket.getRecvBufferBytes(fd);
    const send_large = try socket.getSendBufferBytes(fd);
    try std.testing.expect(recv_large >= recv_small);
    try std.testing.expect(send_large >= send_small);
}

test "platform.net: batch receive leaves address storage untouched without a capacity" {
    const fd = try socket.socket(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(fd);
    var local = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try socket.bind(fd, local.sockaddrConst(), local.len);
    try socket.getsockname(fd, local.sockaddrMut(), &local.len);
    try socket.setRecvTimeoutMs(fd, 1000);

    var peer: socket.sockaddr_storage = undefined;
    var capacity: socket.socklen_t = @sizeOf(socket.sockaddr_storage);
    var bytes: [2]u8 = undefined;
    var batch = [_]net.RecvMsgBatchItem{
        .{ .buffer = bytes[0..1], .addr = @ptrCast(&peer) },
        .{ .buffer = bytes[1..], .addrlen = &capacity },
    };
    for ([_]usize{ 1, 2 }) |count| {
        @memset(std.mem.asBytes(&peer), 0xaa);
        for (0..count) |_| _ = try net.sendto(fd, "x", 0, local.sockaddrConst(), local.len);
        try std.testing.expectEqual(count, try net.recvmmsgBatch(fd, batch[0..count], 0));
        try std.testing.expect(std.mem.allEqual(u8, bytes[0..count], 'x'));
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&peer), 0xaa));
        try std.testing.expectEqual(@sizeOf(socket.sockaddr_storage), capacity);
    }
}
