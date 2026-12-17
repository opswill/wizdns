// UDP backlog partial-error progress and bounded continuation on real local sockets.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Queue = wizdns.internals.ingress.udp_response_queue.Queue;

fn recvOne(fd: compat.socket.socket_t, buf: []u8) !usize {
    const deadline_ns = compat.net.makeDeadlineNs(5_000);
    while (true) {
        try compat.net.waitSocketUntil(fd, @intCast(compat.poll.POLL.IN), deadline_ns);
        return compat.net.recv(fd, buf, 0) catch |err| switch (err) {
            error.WouldBlock => continue,
            else => return err,
        };
    }
}

fn bindLoopbackUdp() !struct {
    sock: compat.socket.socket_t,
    address: compat.socket.sockaddr_storage,
    address_len: compat.socket.socklen_t,
} {
    const loopback = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const sock = try compat.socket.socketNonBlockingCloseOnExec(loopback.family(), compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    errdefer compat.socket.close(sock);
    try compat.socket.bind(sock, loopback.sockaddrConst(), loopback.getOsSockLen());
    var address: compat.socket.sockaddr_storage = std.mem.zeroes(compat.socket.sockaddr_storage);
    var address_len: compat.socket.socklen_t = @sizeOf(@TypeOf(address));
    try compat.socket.getsockname(sock, @ptrCast(&address), &address_len);
    return .{ .sock = sock, .address = address, .address_len = address_len };
}

test "UDP response queue: partial batch errors do not strand later responses" {
    const receiver = try bindLoopbackUdp();
    defer compat.socket.close(receiver.sock);
    const destination = compat.dns_resolve.Address.fromSockaddrStorage(receiver.address, receiver.address_len);
    const sender = try compat.socket.socketNonBlockingCloseOnExec(destination.family(), compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(sender);
    var queue = try Queue.init(std.testing.allocator, 3);
    defer queue.deinit(std.testing.allocator);
    queue.head = 2;
    for (0..3) |index| {
        // Seed an existing backlog: the middle datagram has an invalid destination.
        const entry = &queue.items[(queue.head + index) % queue.items.len];
        queue.count += 1;
        entry.* = .{ .client_addr = receiver.address, .client_len = if (index == 1) 0 else receiver.address_len, .request_id = @splat(0), .len = 1 };
        entry.body[0] = @intCast(index);
    }
    try std.testing.expect(!queue.flush(sender));
    try std.testing.expect(!queue.hasPending());
    for ([_]u8{ 0, 2 }) |expected| {
        var buffer: [8]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try recvOne(receiver.sock, &buffer));
        try std.testing.expectEqual(expected, buffer[0]);
    }
}

test "UDP response queue: budget exhaustion and wrap preserve order capacity and snapshots" {
    const receiver = try bindLoopbackUdp();
    defer compat.socket.close(receiver.sock);
    const destination = compat.dns_resolve.Address.fromSockaddrStorage(receiver.address, receiver.address_len);
    const sender = try compat.socket.socketNonBlockingCloseOnExec(destination.family(), compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(sender);
    var queue = try Queue.init(std.testing.allocator, 65);
    defer queue.deinit(std.testing.allocator);
    for (0..65) |index| {
        const entry = &queue.items[index];
        queue.count += 1;
        entry.* = .{ .client_addr = receiver.address, .client_len = receiver.address_len, .request_id = @splat(0), .len = 1 };
        entry.body[0] = @intCast(index);
    }
    try std.testing.expect(queue.flush(sender));
    try std.testing.expectEqual(@as(usize, 1), queue.snapshot().depth);
    for (0..64) |index| {
        var buffer: [8]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try recvOne(receiver.sock, &buffer));
        try std.testing.expectEqual(@as(u8, @intCast(index)), buffer[0]);
    }
    const request_id: [8]u8 = @splat(0);
    for (65..129) |index| {
        const body = [_]u8{@intCast(index)};
        queue.sendOrQueue(sender, &receiver.address, receiver.address_len, &request_id, &body);
    }
    const full = queue.snapshot();
    try std.testing.expectEqual(@as(usize, 65), full.depth);
    try std.testing.expectEqual(@as(usize, 65), full.peak);
    try std.testing.expectEqual(@as(usize, 65), full.max_len);
    queue.sendOrQueue(sender, &receiver.address, receiver.address_len, &request_id, &.{129});
    var oversized: [wizdns.internals.ingress.udp_response_queue.packet_capacity + 1]u8 = @splat(0);
    queue.sendOrQueue(sender, &receiver.address, receiver.address_len, &request_id, &oversized);
    try std.testing.expectEqual(@as(usize, 2), queue.snapshot().dropped);
    try std.testing.expect(queue.flush(sender));
    try std.testing.expectEqual(@as(usize, 1), queue.snapshot().depth);
    for (64..128) |index| {
        var buffer: [8]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try recvOne(receiver.sock, &buffer));
        try std.testing.expectEqual(@as(u8, @intCast(index)), buffer[0]);
    }
    try std.testing.expect(!queue.flush(sender));
    try std.testing.expect(!queue.hasPending());
    try std.testing.expectEqual(@as(usize, 0), queue.snapshot().depth);
    var last: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try recvOne(receiver.sock, &last));
    try std.testing.expectEqual(@as(u8, 128), last[0]);
    queue.sendOrQueue(sender, &receiver.address, receiver.address_len, &request_id, &.{130});
    try std.testing.expect(!queue.hasPending());
    try std.testing.expectEqual(@as(usize, 1), try recvOne(receiver.sock, &last));
    try std.testing.expectEqual(@as(u8, 130), last[0]);
}

test "UDP response queue: direct batches skip a failed destination without resending the prefix" {
    const receiver = try bindLoopbackUdp();
    defer compat.socket.close(receiver.sock);
    const sender = try bindLoopbackUdp();
    defer compat.socket.close(sender.sock);
    var queue = try Queue.init(std.testing.allocator, 1);
    defer queue.deinit(std.testing.allocator);
    const id = "BATCHUDP".*;
    const bodies = [_][1]u8{ .{1}, .{2}, .{3} };
    var responses: [3]Queue.Response = undefined;
    for (&responses, &bodies, 0..) |*r, *body, i| {
        r.* = .{ .addr = &receiver.address, .len = if (i == 1) 0 else receiver.address_len, .id = &id, .body = body };
    }
    queue.sendBatch(sender.sock, &responses);
    try std.testing.expect(!queue.hasPending());
    for ([_]u8{ 1, 3 }) |expected| {
        var buf: [8]u8 = undefined;
        try std.testing.expectEqual(1, try recvOne(receiver.sock, &buf));
        try std.testing.expectEqual(expected, buf[0]);
    }
}
