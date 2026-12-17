// Transport client tests.

const std = @import("std");
const wizdns = @import("wizdns");

const compat_time = wizdns.platform.compat.time;
const compat_net = wizdns.platform.compat.net;
const compat_socket = wizdns.platform.compat.socket;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const socks5 = wizdns.internals.transport.socks5;
const socks5_address = wizdns.internals.transport.socks5_address;
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;

test "transport.socks5: method greeting only advertises configured authentication" {
    var buf: [4]u8 = undefined;

    try std.testing.expectEqualSlices(u8, &.{ 5, 1, 0 }, try socks5.buildMethodRequest(.{
        .address = "127.0.0.1",
        .port = 1080,
    }, &buf));
    try std.testing.expectEqualSlices(u8, &.{ 5, 2, 0, 2 }, try socks5.buildMethodRequest(.{
        .address = "127.0.0.1",
        .port = 1080,
        .username = "user",
        .password = "password",
    }, &buf));
    try std.testing.expectError(error.InvalidProxyAuthConfig, socks5.buildMethodRequest(.{
        .address = "127.0.0.1",
        .port = 1080,
        .username = "user",
    }, &buf));
}

test "transport.socks5: authentication request accepts maximum credential lengths" {
    const username = @as([255]u8, @splat('u'));
    const password = @as([255]u8, @splat('p'));
    var buf: [socks5.AUTH_REQUEST_MAX]u8 = undefined;

    const request = try socks5.buildAuthRequest(.{
        .address = "127.0.0.1",
        .port = 1080,
        .username = &username,
        .password = &password,
    }, &buf);

    try std.testing.expectEqual(@as(usize, 513), request.len);
    try std.testing.expectEqual(@as(u8, 255), request[1]);
    try std.testing.expectEqual(@as(u8, 255), request[257]);
    try std.testing.expectEqualSlices(u8, &username, request[2..257]);
    try std.testing.expectEqualSlices(u8, &password, request[258..]);
}

fn socketAddress(fd: compat_socket.socket_t) !dns_resolve.Address {
    var storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var len: compat_socket.socklen_t = @sizeOf(@TypeOf(storage));
    try compat_socket.getsockname(fd, @ptrCast(&storage), &len);
    return dns_resolve.Address.fromSockaddrStorage(storage, len);
}

test "transport.socks5: derive relay ip from peer when BND.ADDR is unspecified" {
    const pair = try TcpPair.init();
    defer pair.deinit();
    const relay = try socks5.deriveRelayFromPeer(pair.local, 5300);
    try std.testing.expectEqual(@as(u16, 5300), relay.getPort());
    try std.testing.expectEqual(@as(u32, compat_socket.AF.INET), relay.family());
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &(try relay.getIpBytes()).ip4);
}

test "transport.socks5: udp FRAG != 0 is rejected" {
    const recv_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);

    const recv_fd = try compat_socket.socketNonBlockingCloseOnExec(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(recv_fd);
    try compat_socket.bind(recv_fd, recv_addr.sockaddrConst(), recv_addr.getOsSockLen());

    var bound: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var bound_len: compat_socket.socklen_t = @sizeOf(@TypeOf(bound));
    try compat_socket.getsockname(recv_fd, @ptrCast(&bound), &bound_len);

    const send_fd = try compat_socket.socket(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(send_fd);
    try compat_socket.bind(send_fd, recv_addr.sockaddrConst(), recv_addr.getOsSockLen());
    const relay_addr = try socketAddress(send_fd);

    var pkt: [3 + 1 + 4 + 2 + 3]u8 = undefined;
    pkt[0] = 0;
    pkt[1] = 0;
    pkt[2] = 1;
    pkt[3] = 0x01;
    pkt[4] = 1;
    pkt[5] = 1;
    pkt[6] = 1;
    pkt[7] = 1;
    pkt[8] = 0;
    pkt[9] = 53;
    pkt[10] = 'a';
    pkt[11] = 'b';
    pkt[12] = 'c';

    try std.testing.expectEqual(pkt.len, try compat_net.sendto(send_fd, &pkt, 0, @ptrCast(&bound), bound_len));

    const udp_buf = try std.testing.allocator.alloc(u8, socks5.SOCKS5_UDP_PACKET_CAPACITY);
    defer std.testing.allocator.free(udp_buf);

    var assoc = socks5.UdpAssociate{
        .control_fd = send_fd,
        .udp_fd = recv_fd,
        .relay_addr = relay_addr,
        .target_addr = dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53),
        .udp_buf = udp_buf,
    };

    try compat_net.waitReadable(recv_fd, 1000);
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.Socks5UdpFragmentNotSupported, assoc.recvPayloadNoWait(&out));
}

test "transport.socks5: udp decode supports ATYP IPv6" {
    const recv_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);

    const recv_fd = try compat_socket.socketNonBlockingCloseOnExec(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(recv_fd);
    try compat_socket.bind(recv_fd, recv_addr.sockaddrConst(), recv_addr.getOsSockLen());

    var bound: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var bound_len: compat_socket.socklen_t = @sizeOf(@TypeOf(bound));
    try compat_socket.getsockname(recv_fd, @ptrCast(&bound), &bound_len);

    const send_fd = try compat_socket.socket(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(send_fd);
    try compat_socket.bind(send_fd, recv_addr.sockaddrConst(), recv_addr.getOsSockLen());
    const relay_addr = try socketAddress(send_fd);

    const payload = "xyz";
    var pkt: [3 + 1 + 16 + 2 + payload.len]u8 = undefined;
    var off: usize = 0;
    pkt[off] = 0;
    off += 1;
    pkt[off] = 0;
    off += 1;
    pkt[off] = 0;
    off += 1;
    pkt[off] = 0x04;
    off += 1;
    @memset(pkt[off .. off + 16], 0);
    pkt[off + 15] = 1;
    off += 16;
    pkt[off] = 0;
    pkt[off + 1] = 53;
    off += 2;
    @memcpy(pkt[off .. off + payload.len], payload);

    try std.testing.expectEqual(pkt.len, try compat_net.sendto(send_fd, &pkt, 0, @ptrCast(&bound), bound_len));

    const udp_buf = try std.testing.allocator.alloc(u8, socks5.SOCKS5_UDP_PACKET_CAPACITY);
    defer std.testing.allocator.free(udp_buf);

    var assoc = socks5.UdpAssociate{
        .control_fd = send_fd,
        .udp_fd = recv_fd,
        .relay_addr = relay_addr,
        .target_addr = dns_resolve.initIp6(.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 53, 0, 0),
        .udp_buf = udp_buf,
    };

    try compat_net.waitReadable(recv_fd, 1000);
    var out: [64]u8 = undefined;
    const n = try assoc.recvPayloadNoWait(&out);
    try std.testing.expectEqual(payload.len, n);
    try std.testing.expectEqualStrings(payload, out[0..n]);
}

test "transport.socks5: udp rejects datagrams from unexpected relay" {
    const recv_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);

    const recv_fd = try compat_socket.socketNonBlockingCloseOnExec(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(recv_fd);
    try compat_socket.bind(recv_fd, recv_addr.sockaddrConst(), recv_addr.getOsSockLen());

    const relay_fd = try compat_socket.socket(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(relay_fd);
    try compat_socket.bind(relay_fd, recv_addr.sockaddrConst(), recv_addr.getOsSockLen());
    const relay_addr = try socketAddress(relay_fd);

    var bound: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var bound_len: compat_socket.socklen_t = @sizeOf(@TypeOf(bound));
    try compat_socket.getsockname(recv_fd, @ptrCast(&bound), &bound_len);

    const send_fd = try compat_socket.socket(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(send_fd);

    const pkt = [_]u8{ 0, 0, 0, 1, 1, 1, 1, 1, 0, 53, 'o', 'k' };
    try std.testing.expectEqual(pkt.len, try compat_net.sendto(send_fd, &pkt, 0, @ptrCast(&bound), bound_len));

    const udp_buf = try std.testing.allocator.alloc(u8, socks5.SOCKS5_UDP_PACKET_CAPACITY);
    defer std.testing.allocator.free(udp_buf);

    var assoc = socks5.UdpAssociate{
        .control_fd = relay_fd,
        .udp_fd = recv_fd,
        .relay_addr = relay_addr,
        .target_addr = dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53),
        .udp_buf = udp_buf,
    };

    try compat_net.waitReadable(recv_fd, 1000);
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.Socks5UdpRelayMismatch, assoc.recvPayloadNoWait(&out));
}

test "transport.socks5: udp send supports large payload without staging copy" {
    const allocator = std.testing.allocator;
    const recv_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);

    const recv_fd = try compat_socket.socketNonBlockingCloseOnExec(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(recv_fd);
    try compat_socket.bind(recv_fd, recv_addr.sockaddrConst(), recv_addr.getOsSockLen());

    var bound: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var bound_len: compat_socket.socklen_t = @sizeOf(@TypeOf(bound));
    try compat_socket.getsockname(recv_fd, @ptrCast(&bound), &bound_len);
    const relay_addr = dns_resolve.Address.fromSockaddrStorage(bound, bound_len);

    const send_fd = try compat_socket.socket(recv_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(send_fd);

    // Stay below Darwin's default UDP max datagram size (9216 bytes) while still
    // exercising a payload much larger than any inline staging buffer.
    const payload = try allocator.alloc(u8, 8 * 1024);
    defer allocator.free(payload);
    for (payload, 0..) |*b, i| b.* = @intCast(i % 251);

    var assoc = socks5.UdpAssociate{
        .control_fd = send_fd,
        .udp_fd = send_fd,
        .relay_addr = relay_addr,
        .target_addr = dns_resolve.initIp4(.{ 8, 8, 4, 4 }, 5353),
    };

    try assoc.sendPayloadNoWait(payload);

    const raw = try allocator.alloc(u8, payload.len + 16);
    defer allocator.free(raw);
    try compat_net.waitReadable(recv_fd, 1000);
    const n = try compat_net.recvfrom(recv_fd, raw, 0, null, null);

    try std.testing.expectEqual(payload.len + 10, n);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 1, 8, 8, 4, 4 }, raw[0..8]);
    try std.testing.expectEqual(@as(u16, 5353), std.mem.readInt(u16, raw[8..10], .big));
    try std.testing.expectEqualSlices(u8, payload, raw[10..n]);
}

test "transport.socks5: hostname proxy uses injected resolver" {
    const TestResolver = struct {
        called: bool = false,

        fn resolve(ptr: *anyopaque, hostname: []const u8, port: u16, allocator: std.mem.Allocator) anyerror!dns_resolve.Address {
            _ = allocator;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.called = true;
            try std.testing.expectEqualStrings("proxy.example.com", hostname);
            try std.testing.expectEqual(@as(u16, 1080), port);
            return dns_resolve.initIp4(.{ 9, 8, 7, 6 }, port);
        }
    };

    var resolver_state = TestResolver{};
    const proxy = socks5.ProxyConfig{
        .address = "proxy.example.com",
        .port = 1080,
        .resolver = .{ .ptr = &resolver_state, .vtable = &.{ .resolve = TestResolver.resolve } },
    };

    const addr = try socks5.resolveProxyAddress(std.testing.allocator, proxy);
    try std.testing.expect(resolver_state.called);
    try std.testing.expectEqual(@as(u16, 1080), addr.getPort());
    try std.testing.expectEqualSlices(u8, &.{ 9, 8, 7, 6 }, &(try addr.getIpBytes()).ip4);
}

test "transport.socks5: ip proxy bypasses injected resolver" {
    const TestResolver = struct {
        called: bool = false,

        fn resolve(ptr: *anyopaque, hostname: []const u8, port: u16, allocator: std.mem.Allocator) anyerror!dns_resolve.Address {
            _ = hostname;
            _ = port;
            _ = allocator;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.called = true;
            return dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 1080);
        }
    };

    var resolver_state = TestResolver{};
    const proxy = socks5.ProxyConfig{
        .address = "127.0.0.9",
        .port = 1080,
        .resolver = .{ .ptr = &resolver_state, .vtable = &.{ .resolve = TestResolver.resolve } },
    };

    const addr = try socks5.resolveProxyAddress(std.testing.allocator, proxy);
    try std.testing.expect(!resolver_state.called);
    try std.testing.expectEqual(@as(u16, 1080), addr.getPort());
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 9 }, &(try addr.getIpBytes()).ip4);
}

test "transport.socks5: tcp connect accepts a u64 timeout budget" {
    const reserved_addr = try @import("../../../support/core/port_reservation.zig").releasedTcpAddress();

    if (socks5.connectViaSocks5(
        std.testing.allocator,
        .{ .address = "127.0.0.1", .port = reserved_addr.getPort() },
        dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53),
        @as(u64, std.math.maxInt(u32)) + 1,
    )) |fd| {
        compat_socket.close(fd);
        return error.TestExpectedRefusal;
    } else |err| try std.testing.expectEqual(error.ConnectionRefused, err);
}

test "transport.socks5: asynchronous UDP association yields through fragmented replies" {
    const address = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listen = try compat_socket.socket(address.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    defer compat_socket.close(listen);
    try compat_socket.bind(listen, address.sockaddrConst(), address.getOsSockLen());
    try compat_socket.listen(listen, 1);
    var assoc = try socks5.beginUdpAssociate(std.testing.allocator, .{
        .address = "127.0.0.1",
        .port = (try socketAddress(listen)).getPort(),
    }, dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53), 2000);
    defer assoc.deinit();
    try compat_net.waitReadable(listen, 1000);
    const peer = try compat_socket.acceptNonBlockingCloseOnExec(listen, null, null);
    defer compat_socket.close(peer);
    try compat_net.waitWritable(assoc.control_fd, 1000);
    try std.testing.expect(!try assoc.driveSetup(compat_time.monotonicNs(), false, true));
    try std.testing.expectEqual(.read, assoc.setup.?.waitFor());
    var greeting: [3]u8 = undefined;
    try socks5_address.recvExact(peer, &greeting, compat_net.makeDeadlineNs(1000));
    try std.testing.expectEqualSlices(u8, &.{ 5, 1, 0 }, &greeting);
    try socks5_address.sendAll(peer, &.{5}, compat_net.makeDeadlineNs(1000));
    try compat_net.waitReadable(assoc.control_fd, 1000);
    try std.testing.expect(!try assoc.driveSetup(compat_time.monotonicNs(), true, false));
    try socks5_address.sendAll(peer, &.{0}, compat_net.makeDeadlineNs(1000));
    try compat_net.waitReadable(assoc.control_fd, 1000);
    try std.testing.expect(!try assoc.driveSetup(compat_time.monotonicNs(), true, false));
    var command: [10]u8 = undefined;
    try socks5_address.recvExact(peer, &command, compat_net.makeDeadlineNs(1000));
    try std.testing.expectEqualSlices(u8, &.{ 5, 3, 0, 1 }, command[0..4]);
    try std.testing.expect(std.mem.readInt(u16, command[8..10], .big) != 0);
    const reply = [_]u8{ 5, 0, 0, 1, 0, 0, 0, 0, 0x14, 0xb4 };
    try socks5_address.sendAll(peer, reply[0..6], compat_net.makeDeadlineNs(1000));
    try compat_net.waitReadable(assoc.control_fd, 1000);
    try std.testing.expect(!try assoc.driveSetup(compat_time.monotonicNs(), true, false));
    try socks5_address.sendAll(peer, reply[6..], compat_net.makeDeadlineNs(1000));
    try compat_net.waitReadable(assoc.control_fd, 1000);
    while (!try assoc.driveSetup(compat_time.monotonicNs(), true, false)) {
        try compat_net.waitReadable(assoc.control_fd, 1000);
    }
    try std.testing.expect(assoc.setup == null);
    try std.testing.expect(assoc.setup_deadline_ns == null);
    try std.testing.expectEqual(@as(u16, 5300), assoc.relay_addr.getPort());
    try std.testing.expect(!assoc.relay_addr.isUnspecified());
}

test "transport.socks5: stalled UDP association times out without blocking drive" {
    const address = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listen = try compat_socket.socket(address.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    defer compat_socket.close(listen);
    try compat_socket.bind(listen, address.sockaddrConst(), address.getOsSockLen());
    try compat_socket.listen(listen, 1);
    var assoc = try socks5.beginUdpAssociate(std.testing.allocator, .{
        .address = "127.0.0.1",
        .port = (try socketAddress(listen)).getPort(),
    }, dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53), 2000);
    defer assoc.deinit();
    try compat_net.waitReadable(listen, 1000);
    const peer = try compat_socket.acceptNonBlockingCloseOnExec(listen, null, null);
    defer compat_socket.close(peer);
    try compat_net.waitWritable(assoc.control_fd, 1000);
    try std.testing.expect(!try assoc.driveSetup(compat_time.monotonicNs(), false, true));
    const deadline = assoc.setup_deadline_ns.?;
    try std.testing.expect(!try assoc.driveSetup(deadline - 1, false, false));
    try std.testing.expectError(error.Timeout, assoc.driveSetup(deadline, false, false));
}

test "transport.socks5: asynchronous UDP association rejects authentication refusal" {
    const address = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listen = try compat_socket.socket(address.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    defer compat_socket.close(listen);
    try compat_socket.bind(listen, address.sockaddrConst(), address.getOsSockLen());
    try compat_socket.listen(listen, 1);
    var assoc = try socks5.beginUdpAssociate(std.testing.allocator, .{
        .address = "127.0.0.1",
        .port = (try socketAddress(listen)).getPort(),
    }, dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53), 2000);
    defer assoc.deinit();
    try compat_net.waitReadable(listen, 1000);
    const peer = try compat_socket.acceptNonBlockingCloseOnExec(listen, null, null);
    defer compat_socket.close(peer);
    try compat_net.waitWritable(assoc.control_fd, 1000);
    try std.testing.expect(!try assoc.driveSetup(compat_time.monotonicNs(), false, true));
    try socks5_address.sendAll(peer, &.{ 5, 255 }, compat_net.makeDeadlineNs(1000));
    try compat_net.waitReadable(assoc.control_fd, 1000);
    try std.testing.expectError(error.NoAcceptableSocks5AuthMethod, assoc.driveSetup(compat_time.monotonicNs(), true, false));
    try std.testing.expect(assoc.setup != null);
}

test "transport.socks5: established association detects control EOF and unexpected data" {
    const pair = try TcpPair.init();
    defer compat_socket.close(pair.local);
    var peer_open = true;
    defer if (peer_open) compat_socket.close(pair.peer);
    const assoc = socks5.UdpAssociate{
        .control_fd = pair.local,
        .udp_fd = pair.local,
        .relay_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 53),
        .target_addr = dns_resolve.initIp4(.{ 1, 1, 1, 1 }, 53),
    };
    try assoc.checkControl();
    try socks5_address.sendAll(pair.peer, "x", compat_net.makeDeadlineNs(1000));
    try compat_net.waitReadable(pair.local, 1000);
    try std.testing.expectError(error.InvalidSocks5Reply, assoc.checkControl());
    var byte: [1]u8 = undefined;
    try socks5_address.recvExact(pair.local, &byte, compat_net.makeDeadlineNs(1000));
    compat_socket.close(pair.peer);
    peer_open = false;
    try compat_net.waitReadable(pair.local, 1000);
    try std.testing.expectError(error.ConnectionClosed, assoc.checkControl());
}
