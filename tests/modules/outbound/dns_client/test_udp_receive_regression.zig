// UDP receive fairness and SOCKS5 datagram rejection without failing live queries.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const socks5 = wizdns.internals.transport.socks5;
const socket = wizdns.platform.compat.socket;
const net = wizdns.platform.compat.net;
const address = wizdns.platform.compat.dns_resolve;
const time = wizdns.platform.compat.time;

const BoundSocket = struct {
    fd: socket.socket_t,
    addr: address.Address,

    fn init() !BoundSocket {
        const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
        errdefer socket.close(fd);
        var addr = address.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.bind(fd, addr.sockaddrConst(), addr.getOsSockLen());
        try socket.getsockname(fd, addr.sockaddrMut(), &addr.len);
        return .{ .fd = fd, .addr = addr };
    }

    fn send(self: BoundSocket, target: address.Address, data: []const u8) !void {
        const empty = [_]u8{0};
        const payload = if (data.len == 0) empty[0..0] else data;
        _ = try net.sendto(self.fd, payload, 0, target.sockaddrConst(), target.getOsSockLen());
    }
};

test "outbound.udp: direct receive yields with invalid datagrams queued" {
    try expectInvalidDatagramsYield(false);
}

test "outbound.udp: unrelated SOCKS datagrams preserve the pending query" {
    try expectInvalidDatagramsYield(true);
}

test "outbound.udp: late canceled response does not exhaust live receive budget" {
    const allocator = std.testing.allocator;
    const relay = try BoundSocket.init();
    defer socket.close(relay.fd);
    const receiver = try BoundSocket.init();
    defer socket.close(receiver.fd);
    const driver = try clients.udp.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = relay.addr.getPort(),
        .request_capacity = 2,
    });
    defer driver.asDriver().deinit();
    driver.connection = .{ .socket_fd = receiver.fd, .connected = true };
    defer driver.connection = .{};
    try socket.connect(receiver.fd, relay.addr.sockaddrConst(), relay.addr.getOsSockLen());

    const query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 };
    var second = query;
    second[1] = 0x35;
    const now = time.monotonicNs();
    try driver.asDriver().submit(.{
        .token = 1,
        .request_id = @splat('A'),
        .dns_query = &query,
        .deadline_ns = now + 5 * std.time.ns_per_s,
    }, allocator);
    try driver.asDriver().submit(.{
        .token = 2,
        .request_id = @splat('B'),
        .dns_query = &second,
        .deadline_ns = now + 5 * std.time.ns_per_s,
    }, allocator);

    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*item| item.body.deinit();
        out.deinit(allocator);
    }
    try driver.asDriver().onEvent(now, .{ .writable = true }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 2), driver.requests.live_count);
    const canceled_id = driver.requests.findByToken(1).?.id();
    const live_id = driver.requests.findByToken(2).?.id();
    driver.asDriver().cancel(1);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);
    try std.testing.expectEqual(@as(usize, 1), (driver.requests.ids.count - driver.requests.live_count));

    var canceled = query;
    std.mem.writeInt(u16, canceled[0..2], canceled_id, .big);
    canceled[2] = 0x81;
    var live = second;
    std.mem.writeInt(u16, live[0..2], live_id, .big);
    live[2] = 0x81;
    // The late canceled response arrives first and must not consume the live
    // query's receive budget.
    try relay.send(receiver.addr, &canceled);
    try relay.send(receiver.addr, &live);

    try net.waitReadable(receiver.fd, 1000);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, driver.asDriver().onEvent(now, .{ .readable = true }, failing.allocator(), &out));
    try std.testing.expectEqual(@as(u64, 0), driver.recv_packets_total);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);

    // The two packets can become readable on separate owner turns.
    for (0..2) |_| {
        try net.waitReadable(receiver.fd, 1000);
        try driver.asDriver().onEvent(now, .{ .readable = true }, allocator, &out);
        if (out.items.len != 0) break;
    }
    var seen_live = false;
    for (out.items) |*item| {
        if (item.token == 2) {
            try std.testing.expect(item.err == null);
            seen_live = true;
        }
    }
    try std.testing.expect(seen_live);
}

fn expectInvalidDatagramsYield(proxied: bool) !void {
    const allocator = std.testing.allocator;
    const control = try @import("../../../support/core/tcp_pair.zig").TcpPair.init();
    defer control.deinit();
    const relay = try BoundSocket.init();
    defer socket.close(relay.fd);
    const intruder = try BoundSocket.init();
    defer socket.close(intruder.fd);
    const receiver = try BoundSocket.init();
    defer socket.close(receiver.fd);
    const target = if (proxied) address.initIp4(.{ 1, 1, 1, 1 }, 53) else relay.addr;
    const driver = try clients.udp.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = relay.addr.getPort(),
        .request_capacity = 1,
    });
    defer driver.asDriver().deinit();
    const udp_buf = try allocator.alloc(u8, socks5.SOCKS5_UDP_PACKET_CAPACITY);
    defer allocator.free(udp_buf);
    driver.connection = .{
        .socket_fd = receiver.fd,
        .connected = true,
        .proxy_assoc = if (proxied) .{
            .control_fd = control.local,
            .udp_fd = receiver.fd,
            .relay_addr = relay.addr,
            .target_addr = target,
            .udp_buf = udp_buf,
        } else null,
    };
    // These sockets and buffer remain owned by the test.
    defer driver.connection = .{};
    if (!proxied) try socket.connect(receiver.fd, relay.addr.sockaddrConst(), relay.addr.getOsSockLen());

    const query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 };
    const now = time.monotonicNs();
    try driver.asDriver().submit(.{
        .token = 1,
        .request_id = @splat('R'),
        .dns_query = &query,
        .deadline_ns = now + 5 * std.time.ns_per_s,
    }, allocator);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*item| item.body.deinit();
        out.deinit(allocator);
    }
    const id = driver.requests.findByToken(1).?.id();
    var response = query;
    std.mem.writeInt(u16, response[0..2], id, .big);
    response[2] = 0x81;
    const header = [_]u8{ 0, 0, 0, 1, 1, 1, 1, 1, 0, 53 };
    var framed: [header.len + response.len]u8 = undefined;
    @memcpy(framed[0..header.len], &header);
    @memcpy(framed[header.len..], &response);

    // A matching datagram already queued before the first send belongs to an earlier query.
    try relay.send(receiver.addr, if (proxied) &framed else &response);
    try net.waitReadable(receiver.fd, 1000);
    try driver.asDriver().onEvent(now, .{ .readable = true, .writable = true }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expect(driver.requests.findByToken(1).?.sent);
    try std.testing.expectEqual(@as(u64, 1), driver.sent_packets_total);
    try driver.asDriver().onEvent(now, .{}, allocator, &out);

    if (proxied) {
        try intruder.send(receiver.addr, &framed);
        try net.waitReadable(receiver.fd, 1000);
        try driver.asDriver().onEvent(now, .{ .auxiliary = true }, allocator, &out);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);
        for ([_]usize{ 0, 2, 3, 4 }) |offset| {
            var invalid = framed;
            invalid[offset] = 99;
            try relay.send(receiver.addr, &invalid);
        }
        try relay.send(receiver.addr, &.{});
        try relay.send(receiver.addr, &framed);
    } else {
        for (0..6) |_| try relay.send(receiver.addr, &.{});
        try relay.send(receiver.addr, &response);
    }

    // One admitted query bounds each event to one consumed datagram.
    for (0..6) |_| {
        try net.waitReadable(receiver.fd, 1000);
        try driver.asDriver().onEvent(now, .{ .readable = true, .writable = false }, allocator, &out);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);
    }
    try net.waitReadable(receiver.fd, 1000);
    try driver.asDriver().onEvent(now, .{ .readable = true, .writable = false }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expect(out.items[0].err == null);
    try std.testing.expectEqual(@as(u64, 8), driver.recv_packets_total);
    try std.testing.expectEqual(@as(u64, 7), driver.discarded_responses_total);
    response[0] = query[0];
    response[1] = query[1];
    try std.testing.expectEqualSlices(u8, &response, out.items[0].body.slice());
}

test "outbound.quic: receive budget yields and resets each owner turn" {
    const IoTurn = clients.quic_udp_channel.IoTurn;
    var turn: IoTurn = .{};
    for (0..IoTurn.RECV_PACKET_BUDGET) |consumed| {
        try std.testing.expect(turn.canReceive(consumed));
        try std.testing.expect(!turn.read_pending);
    }
    try std.testing.expect(!turn.canReceive(IoTurn.RECV_PACKET_BUDGET));
    try std.testing.expect(turn.needsTurn(false));
    try std.testing.expect(!turn.begin());
    try std.testing.expect(!turn.read_pending);
    try std.testing.expect(turn.canReceive(0));
}

test "outbound.quic: empty datagram preserves a pending query" {
    const allocator = std.testing.allocator;
    inline for (.{
        .{ clients.doq_driver.DoqAsyncDriver, .doq },
        .{ clients.doh3_driver.Doh3AsyncDriver, .doh3 },
    }) |entry| {
        const server = try BoundSocket.init();
        defer socket.close(server.fd);
        const driver = try entry[0].init(std.testing.io, allocator, .{
            .protocol = entry[1],
            .request_capacity = 2,
            .address = "127.0.0.1",
            .port = server.addr.getPort(),
            .timeout_ms = 5000,
            .tls_config = .{ .server_name = "dns.example" },
        });
        defer driver.asDriver().deinit();
        const query = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 };
        const now = time.monotonicNs();
        try driver.asDriver().submit(.{
            .token = 1,
            .request_id = @splat('Q'),
            .dns_query = &query,
            .deadline_ns = now + 5 * std.time.ns_per_s,
        }, allocator);
        const fd = driver.client.conn.?.socket;
        var destination = address.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.getsockname(fd, destination.sockaddrMut(), &destination.len);
        try server.send(destination, &.{});
        try net.waitReadable(fd, 1000);
        var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try driver.asDriver().onEvent(now, .{ .readable = true, .writable = false }, allocator, &out);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        var byte: [1]u8 = undefined;
        try std.testing.expectError(error.WouldBlock, net.recv(fd, &byte, 0));
    }
}

test "outbound.quic: discarded SOCKS datagram leaves channel usable" {
    const receiver = try BoundSocket.init();
    defer socket.close(receiver.fd);
    const relay = try BoundSocket.init();
    defer socket.close(relay.fd);
    const intruder = try BoundSocket.init();
    defer socket.close(intruder.fd);
    var storage: [128]u8 = undefined;
    var channel = clients.quic_udp_channel.Channel{
        .socket = receiver.fd,
        .local_addr = receiver.addr,
        .proxy_assoc = .{
            .control_fd = relay.fd,
            .udp_fd = receiver.fd,
            .relay_addr = relay.addr,
            .target_addr = address.initIp4(.{ 1, 1, 1, 1 }, 53),
            .udp_buf = &storage,
        },
    };
    const packet = [_]u8{ 0, 0, 0, 1, 1, 1, 1, 1, 0, 53, 'o', 'k' };
    var out: [128]u8 = undefined;
    try intruder.send(receiver.addr, &packet);
    try net.waitReadable(receiver.fd, 1000);
    try std.testing.expect(try clients.quic_udp_channel.recvPacket(&channel, &out) == null);
    try relay.send(receiver.addr, &packet);
    try net.waitReadable(receiver.fd, 1000);
    const size = (try clients.quic_udp_channel.recvPacket(&channel, &out)).?;
    try std.testing.expectEqualStrings("ok", out[0..size]);
    channel.proxy_assoc.?.udp_buf = null;
    try std.testing.expectError(error.Socks5UdpBufferMissing, clients.quic_udp_channel.recvPacket(&channel, &out));
}

test "outbound.udp: wait snapshot never creates connection for queued work" {
    const allocator = std.testing.allocator;
    const relay = try BoundSocket.init();
    defer socket.close(relay.fd);
    const driver = try clients.udp.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = relay.addr.getPort(),
    });
    defer driver.asDriver().deinit();
    try driver.asDriver().submit(.{
        .token = 1,
        .request_id = @splat('R'),
        .dns_query = &.{ 0x12, 0x34 },
        .deadline_ns = time.monotonicNs() + std.time.ns_per_s,
    }, allocator);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expect(driver.connection.socket_fd == null);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onEvent(time.monotonicNs(), .{}, allocator, &out);
    try std.testing.expect(driver.connection.socket_fd != null);
    try std.testing.expect(driver.asDriver().pollFd().?.interest.read);
    driver.asDriver().cancel(1);
    const idle = driver.asDriver().pollFd() orelse return error.MissingIdleSocket;
    try std.testing.expect(!idle.interest.read and !idle.interest.write);
}

test "outbound.udp: idle SOCKS control closure retires association without query completion" {
    const allocator = std.testing.allocator;
    const driver = try clients.udp.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();
    const control = try @import("../../../support/core/tcp_pair.zig").TcpPair.init();
    var peer_open = true;
    defer if (peer_open) socket.close(control.peer);
    const udp = BoundSocket.init() catch |err| {
        socket.close(control.local);
        return err;
    };
    driver.connection = .{
        .socket_fd = udp.fd,
        .connected = true,
        .proxy_assoc = .{
            .control_fd = control.local,
            .udp_fd = udp.fd,
            .relay_addr = udp.addr,
            .target_addr = udp.addr,
        },
    };
    const idle = driver.asDriver().pollFd() orelse return error.MissingIdleSocket;
    try std.testing.expectEqual(control.local, idle.read_watch_fd.?);
    try std.testing.expect(!idle.interest.read and !idle.interest.write);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onEvent(time.monotonicNs(), .{ .auxiliary = true }, allocator, &out);
    try std.testing.expect(driver.connection.socket_fd != null);
    socket.close(control.peer);
    peer_open = false;
    try net.waitReadable(control.local, 1000);
    try driver.asDriver().onEvent(time.monotonicNs(), .{ .auxiliary = true }, allocator, &out);
    try std.testing.expect(driver.connection.socket_fd == null);
    try std.testing.expect(driver.connection.proxy_assoc == null);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "outbound.udp: unfinished SOCKS lifetime follows remaining queries on events and timers" {
    inline for (.{ false, true }) |use_timeout| {
        inline for (.{ false, true }) |cancel_last| {
            const allocator = std.testing.allocator;
            var proxy = address.initIp4(.{ 127, 0, 0, 1 }, 0);
            const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
            defer socket.close(listener);
            try socket.bind(listener, proxy.sockaddrConst(), proxy.getOsSockLen());
            try socket.listen(listener, 1);
            try socket.getsockname(listener, proxy.sockaddrMut(), &proxy.len);
            const driver = try clients.udp.UdpAsyncDriver.init(allocator, .{
                .protocol = .udp,
                .request_capacity = 8,
                .address = "127.0.0.1",
                .port = 53,
                .proxy = .{ .address = "127.0.0.1", .port = proxy.getPort() },
            });
            defer driver.asDriver().deinit();
            try driver.asDriver().submit(.{
                .token = 1,
                .request_id = @splat('R'),
                .dns_query = &.{ 0x12, 0x34 },
                .deadline_ns = time.monotonicNs() + std.time.ns_per_s,
            }, allocator);
            var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
            defer out.deinit(allocator);
            try driver.asDriver().onEvent(time.monotonicNs(), .{}, allocator, &out);
            try net.waitReadable(listener, 5000);
            const peer = try socket.accept(listener, null, null);
            defer socket.close(peer);
            try std.testing.expect(driver.connection.proxy_assoc.?.setup != null);
            const first_deadline = driver.asDriver().nextDeadlineNs().?;
            driver.connection.proxy_assoc.?.setup_deadline_ns = first_deadline + 10 * std.time.ns_per_s;
            const last_deadline = first_deadline + std.time.ns_per_s;
            try driver.asDriver().submit(.{
                .token = 2,
                .request_id = @splat('S'),
                .dns_query = &.{ 0x56, 0x78 },
                .deadline_ns = last_deadline,
            }, allocator);
            if (use_timeout) {
                try driver.asDriver().onTimeout(first_deadline, allocator, &out);
            } else {
                try driver.asDriver().onEvent(first_deadline, .{}, allocator, &out);
            }
            try std.testing.expectEqual(@as(usize, 1), out.items.len);
            try std.testing.expectEqual(@as(clients.async_driver.QueryToken, 1), out.items[0].token);
            try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
            try std.testing.expect(driver.connection.proxy_assoc.?.setup != null);
            try std.testing.expect(driver.asDriver().pollFd() != null);
            try std.testing.expectEqual(last_deadline, driver.asDriver().nextDeadlineNs().?);
            out.clearRetainingCapacity();
            if (cancel_last) driver.asDriver().cancel(2);
            if (use_timeout) {
                try driver.asDriver().onTimeout(last_deadline, allocator, &out);
            } else {
                try driver.asDriver().onEvent(last_deadline, .{}, allocator, &out);
            }
            if (!cancel_last) {
                try std.testing.expectEqual(@as(usize, 1), out.items.len);
                try std.testing.expectEqual(@as(clients.async_driver.QueryToken, 2), out.items[0].token);
                try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
                out.clearRetainingCapacity();
            }
            try std.testing.expectEqual(@as(usize, 0), driver.requests.live_count);
            try std.testing.expect(driver.connection.proxy_assoc == null);
            try std.testing.expect(driver.connection.socket_fd == null);
            try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
            try driver.asDriver().onTimeout(last_deadline, allocator, &out);
            try driver.asDriver().onEvent(last_deadline, .{}, allocator, &out);
            try std.testing.expect(driver.asDriver().pollFd() == null);
            try std.testing.expectEqual(@as(usize, 0), out.items.len);
        }
    }
}
