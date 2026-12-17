// Outbound protocol basics tests.

const std = @import("std");
const wizdns = @import("wizdns");
const ti = @import("wizdns").internals;

const client = wizdns.internals.outbound.dns_client;
const client_factory = client.client;
const public_protocol = client.protocol;
const test_clients = ti.outbound.dns_client;
const async_driver = test_clients.async_driver;
const udp_client = test_clients.udp;
const tcp_client = test_clients.tcp;
const doh1_driver = test_clients.doh1_driver;
const doh2_driver = test_clients.doh2_driver;
const doh3_driver = test_clients.doh3_driver;
const doh3_client = test_clients.doh3_client;
const doq_driver = test_clients.doq_driver;
const doq_client = test_clients.doq_client;
const compat_time = wizdns.platform.compat.time;
const compat_net = wizdns.platform.compat.net;
const compat_socket = wizdns.platform.compat.socket;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const dns_transport = wizdns.wire.dns_transport;
const tls_context = ti.transport.tls.context;

fn tlsConfig() tls_context.TLSConfig {
    return .{ .server_name = "dns.example" };
}

test "outbound.dns_client: protocol type parsing and tls requirement stay consistent" {
    try std.testing.expectEqual(dns_transport.Protocol.udp, dns_transport.Protocol.fromString("udp").?);
    try std.testing.expectEqual(dns_transport.Protocol.doh, dns_transport.Protocol.fromString("doh").?);
    try std.testing.expectEqual(dns_transport.Protocol.doh1, dns_transport.Protocol.fromString("doh1").?);
    try std.testing.expectEqual(dns_transport.Protocol.doh2, dns_transport.Protocol.fromString("doh2").?);
    try std.testing.expect(dns_transport.Protocol.fromString("bogus") == null);
    try std.testing.expectEqual(dns_transport.Protocol.doh, dns_transport.Protocol.fromConfigString("doh").?);
    try std.testing.expectEqual(dns_transport.Protocol.doh2, public_protocol.selectDohUpstream(null).?.protocol);
    try std.testing.expectEqual(dns_transport.Protocol.doh1, public_protocol.selectDohUpstream(&[_][]const u8{"http/1.1"}).?.protocol);
    try std.testing.expectEqual(dns_transport.Protocol.doh2, public_protocol.selectDohUpstream(&[_][]const u8{ "h2", "http/1.1" }).?.protocol);
    try std.testing.expectEqual(dns_transport.Protocol.doh3, public_protocol.selectDohUpstream(&[_][]const u8{"h3"}).?.protocol);
    try std.testing.expect(public_protocol.selectDohUpstream(&[_][]const u8{"imap"}) == null);
    try std.testing.expectEqual(dns_transport.Protocol.doh1, public_protocol.resolveFixedDohProtocol(&[_][]const u8{"http/1.1"}).?);
    try std.testing.expectEqual(dns_transport.Protocol.doh2, public_protocol.resolveFixedDohProtocol(&[_][]const u8{"h2"}).?);
    try std.testing.expectEqual(dns_transport.Protocol.doh3, public_protocol.resolveFixedDohProtocol(&[_][]const u8{"h3"}).?);
    try std.testing.expect(public_protocol.resolveFixedDohProtocol(&[_][]const u8{ "h2", "http/1.1" }) == null);
    try std.testing.expect(public_protocol.resolveFixedDohProtocol(&[_][]const u8{"imap"}) == null);

    try std.testing.expectEqualStrings("doq", dns_transport.Protocol.doq.toString());
    try std.testing.expect(!dns_transport.Protocol.tcp.requiresTLS());
    try std.testing.expect(dns_transport.Protocol.dot.requiresTLS());
    try std.testing.expect(dns_transport.Protocol.doh.requiresTLS());
    try std.testing.expect(dns_transport.Protocol.doh1.requiresTLS());
    try std.testing.expect(dns_transport.Protocol.doh3.requiresTLS());
}

test "outbound.dns_client: protocol validation and factory reject missing tls config" {
    const tls_required = public_protocol.ProtocolConfig{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
    };

    try std.testing.expectError(error.TLSConfigRequired, tls_required.validate());
    try std.testing.expectError(error.TLSConfigRequired, client_factory.createAsyncDriver(std.testing.io, std.testing.allocator, tls_required));
}

test "outbound.dns_client: direct driver init rejects mismatched protocol" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.UnsupportedProtocol, doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    }));
    try std.testing.expectError(error.UnsupportedProtocol, doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    }));
    try std.testing.expectError(error.UnsupportedProtocol, doh3_driver.Doh3AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .tcp,
        .address = "127.0.0.1",
        .port = 53,
    }));
    try std.testing.expectError(error.UnsupportedProtocol, doq_driver.DoqAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    }));
}

test "outbound.dns_client: tcp driver rejects oversized dns message before framing" {
    const allocator = std.testing.allocator;

    const tcp = try tcp_client.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer tcp.asDriver().deinit();

    const oversized = try allocator.alloc(u8, std.math.maxInt(u16) + 1);
    defer allocator.free(oversized);

    try std.testing.expectError(error.QueryTooLarge, tcp.asDriver().submit(.{
        .token = 1,
        .request_id = @as([8]u8, @splat(0)),
        .dns_query = oversized,
        .deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s,
    }, allocator));
}

test "outbound.dns_client: udp driver rotates internal ids after release" {
    const allocator = std.testing.allocator;

    const udp = try udp_client.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer udp.asDriver().deinit();

    const driver = udp.asDriver();
    const now_ns = compat_time.monotonicNs();
    var query = [_]u8{ 0x12, 0x34, 0x01, 0x00 };

    try driver.submit(.{
        .token = 1,
        .request_id = @as([8]u8, @splat(1)),
        .dns_query = query[0..],
        .deadline_ns = now_ns,
    }, allocator);

    const stale_entry = udp.requests.send_queue.head.?;
    var out = std.ArrayList(async_driver.QueryResponse).empty;
    defer out.deinit(allocator);
    try driver.onTimeout(now_ns + 1, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(?anyerror, error.Timeout), out.items[0].err);
    try std.testing.expectEqual(@as(usize, 0), udp.requests.live_count);
    try std.testing.expectEqual(@as(usize, 0), udp.requests.send_queue.len);

    try driver.submit(.{
        .token = 2,
        .request_id = @as([8]u8, @splat(2)),
        .dns_query = query[0..],
        .deadline_ns = now_ns + std.time.ns_per_s,
    }, allocator);

    const next_id = (udp.requests.findByToken(2) orelse return error.TestExpectedInternalId).id();
    const next_req = udp.requests.findById(next_id) orelse return error.TestExpectedRequest;
    try std.testing.expectEqual(stale_entry, next_req);
    try std.testing.expectEqual(next_req, udp.requests.send_queue.head.?);
    try std.testing.expectEqual(2, next_req.query_token);
}

test "outbound.dns_client: udp cancel releases request storage and queued send work" {
    const allocator = std.testing.allocator;

    const udp = try udp_client.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer udp.asDriver().deinit();

    const driver = udp.asDriver();
    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    var query = [_]u8{ 0x12, 0x34, 0x01, 0x00 };

    try driver.submit(.{
        .token = 10,
        .request_id = @as([8]u8, @splat(1)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);

    const internal_id = (udp.requests.findByToken(10) orelse return error.TestExpectedInternalId).id();
    try std.testing.expect(udp.requests.findById(internal_id) != null);
    try std.testing.expectEqual(@as(usize, 1), udp.requests.live_count);
    try std.testing.expectEqual(@as(usize, 1), udp.requests.send_queue.len);
    try std.testing.expectEqual(deadline_ns, driver.nextDeadlineNs().?);

    driver.cancel(10);

    try std.testing.expect(udp.requests.findById(internal_id) == null);
    try std.testing.expectEqual(@as(usize, 0), udp.requests.live_count);
    try std.testing.expectEqual(@as(usize, 0), udp.requests.send_queue.len);
    try std.testing.expect(driver.nextDeadlineNs() == null);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.onEvent(compat_time.monotonicNs(), .{}, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expect(udp.connection.socket_fd == null);
}

test "outbound.dns_client: udp reused slot retains only its current queued request" {
    const allocator = std.testing.allocator;

    const udp = try udp_client.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = 53,
        .request_capacity = 2,
    });
    defer udp.asDriver().deinit();

    const driver = udp.asDriver();
    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    var query = [_]u8{ 0x12, 0x34, 0x01, 0x00 };

    try driver.submit(.{
        .token = 12,
        .request_id = @as([8]u8, @splat(1)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);
    const first_entry = udp.requests.send_queue.head.?;
    try driver.submit(.{
        .token = 13,
        .request_id = @as([8]u8, @splat(2)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);
    driver.cancel(12);

    try driver.submit(.{
        .token = 14,
        .request_id = @as([8]u8, @splat(3)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);
    try std.testing.expectEqual(@as(usize, 2), udp.requests.send_queue.len);
    const second_entry = udp.requests.send_queue.tail.?;
    try std.testing.expectEqual(@as(async_driver.QueryToken, 13), udp.requests.send_queue.head.?.query_token);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 14), second_entry.query_token);
    try std.testing.expectEqual(first_entry, second_entry);
}

test "outbound.dns_client: udp cancel finds matching token from token index" {
    const allocator = std.testing.allocator;

    const udp = try udp_client.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer udp.asDriver().deinit();

    const driver = udp.asDriver();
    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    const token_a: async_driver.QueryToken = 20;
    const token_b: async_driver.QueryToken = token_a + 131072;
    var query = [_]u8{ 0x12, 0x34, 0x01, 0x00 };

    try driver.submit(.{
        .token = token_a,
        .request_id = @as([8]u8, @splat(1)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);
    try driver.submit(.{
        .token = token_b,
        .request_id = @as([8]u8, @splat(2)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);

    const id_a = (udp.requests.findByToken(token_a) orelse return error.TestExpectedInternalId).id();
    const id_b = (udp.requests.findByToken(token_b) orelse return error.TestExpectedInternalId).id();
    try std.testing.expect(id_a != id_b);
    try std.testing.expectEqual(@as(usize, 2), udp.requests.live_count);

    driver.cancel(token_a);

    try std.testing.expect(udp.requests.findByToken(token_a) == null);
    try std.testing.expectEqual(id_b, udp.requests.findByToken(token_b).?.id());
    try std.testing.expect(udp.requests.findById(id_a) == null);
    try std.testing.expect(udp.requests.findById(id_b) != null);
    try std.testing.expectEqual(@as(usize, 1), udp.requests.live_count);

    driver.cancel(token_b);

    try std.testing.expectEqual(@as(usize, 0), udp.requests.live_count);
    try std.testing.expectEqual(@as(usize, 0), udp.requests.send_queue.len);
}

test "outbound.dns_client: udp cancel quarantines sent internal id after its deadline" {
    const allocator = std.testing.allocator;

    const udp = try udp_client.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
        .timeout_ms = 10,
    });
    defer udp.asDriver().deinit();

    const driver = udp.asDriver();
    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_ms;
    var query = [_]u8{ 0x12, 0x34, 0x01, 0x00 };

    try driver.submit(.{
        .token = 11,
        .request_id = @as([8]u8, @splat(2)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);

    const internal_id = (udp.requests.findByToken(11) orelse return error.TestExpectedInternalId).id();
    const req = udp.requests.findById(internal_id) orelse return error.TestExpectedRequest;
    udp.requests.markSent(req);

    const cancel_before_ns = compat_time.monotonicNs();
    driver.cancel(11);
    const cancel_after_ns = compat_time.monotonicNs();

    try std.testing.expect((udp.requests.ids.get(internal_id) != null));
    try std.testing.expectEqual(@as(usize, 0), udp.requests.live_count);
    try std.testing.expectEqual(@as(usize, 1), (udp.requests.ids.count - udp.requests.live_count));
    const reuse_after_ns = driver.nextDeadlineNs().?;
    try std.testing.expect(reuse_after_ns >= cancel_before_ns + 10 * std.time.ns_per_ms);
    try std.testing.expect(reuse_after_ns <= cancel_after_ns + 10 * std.time.ns_per_ms);

    var out = std.ArrayList(async_driver.QueryResponse).empty;
    defer out.deinit(allocator);
    try driver.onTimeout(deadline_ns + 1, allocator, &out);

    try std.testing.expect((udp.requests.ids.get(internal_id) != null));
    try std.testing.expectEqual(@as(usize, 1), (udp.requests.ids.count - udp.requests.live_count));

    try driver.onTimeout(reuse_after_ns, allocator, &out);

    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expect(!(udp.requests.ids.get(internal_id) != null));
    try std.testing.expectEqual(@as(usize, 0), udp.requests.live_count);
    try std.testing.expectEqual(@as(usize, 0), (udp.requests.ids.count - udp.requests.live_count));
    try std.testing.expect(driver.nextDeadlineNs() == null);
}

test "outbound.dns_client: late udp response keeps canceled internal id quarantined" {
    const allocator = std.testing.allocator;
    const server_fd = try compat_socket.socket(compat_socket.AF.INET, compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(server_fd);

    var server_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try compat_socket.bind(server_fd, server_addr.sockaddrConst(), server_addr.getOsSockLen());
    try compat_socket.getsockname(server_fd, server_addr.sockaddrMut(), &server_addr.len);

    const udp = try udp_client.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = server_addr.getPort(),
        .request_capacity = 1,
    });
    defer udp.asDriver().deinit();

    const driver = udp.asDriver();
    const deadline_ns = compat_time.monotonicNs() + 60 * std.time.ns_per_s;
    var query = [_]u8{ 0x12, 0x34, 0x01, 0x00 };
    try driver.submit(.{
        .token = 12,
        .request_id = @as([8]u8, @splat(3)),
        .dns_query = query[0..],
        .deadline_ns = deadline_ns,
    }, allocator);

    var out = std.ArrayList(async_driver.QueryResponse).empty;
    defer out.deinit(allocator);
    try driver.onEvent(compat_time.monotonicNs(), .{ .readable = false, .writable = true }, allocator, &out);

    const internal_id = (udp.requests.findByToken(12) orelse return error.TestExpectedInternalId).id();
    try std.testing.expect(udp.requests.findById(internal_id).?.sent);
    driver.cancel(12);

    const client_fd = udp.connection.socket_fd orelse return error.TestExpectedUdpSocket;
    var client_addr: dns_resolve.Address = .{ .storage = std.mem.zeroes(compat_socket.sockaddr_storage), .len = @sizeOf(compat_socket.sockaddr_storage) };
    try compat_socket.getsockname(client_fd, client_addr.sockaddrMut(), &client_addr.len);
    var late_response: [2]u8 = undefined;
    std.mem.writeInt(u16, &late_response, internal_id, .big);
    try std.testing.expectEqual(late_response.len, try compat_net.sendto(server_fd, &late_response, 0, client_addr.sockaddrConst(), client_addr.len));
    try compat_net.waitReadable(client_fd, 1000);
    try driver.onEvent(compat_time.monotonicNs(), .{ .readable = true, .writable = false }, allocator, &out);

    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    // Late response on idle socket closes the UDP socket (getting a fresh port) and clears tombstones.
    try std.testing.expect(udp.connection.socket_fd == null);
    try std.testing.expectEqual(@as(usize, 0), (udp.requests.ids.count - udp.requests.live_count));
}

test "outbound.dns_client: udp ready response does not defer another request timeout" {
    const allocator = std.testing.allocator;
    const server_fd = try compat_socket.socket(compat_socket.AF.INET, compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(server_fd);
    var server_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try compat_socket.bind(server_fd, server_addr.sockaddrConst(), server_addr.getOsSockLen());
    try compat_socket.getsockname(server_fd, server_addr.sockaddrMut(), &server_addr.len);
    const udp = try udp_client.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = server_addr.getPort(),
        .request_capacity = 2,
    });
    defer udp.asDriver().deinit();
    const driver = udp.asDriver();
    const now_ns = compat_time.monotonicNs();
    const deadline_ns = now_ns + std.time.ns_per_s;
    const query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 };
    for ([_]u64{ 71, 72 }) |token| {
        try driver.submit(.{
            .token = token,
            .request_id = @as([8]u8, @splat(0)),
            .dns_query = &query,
            .deadline_ns = deadline_ns,
        }, allocator);
    }
    var out = std.ArrayList(async_driver.QueryResponse).empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    try driver.onEvent(now_ns, .{ .readable = false, .writable = true }, allocator, &out);
    const answered_id = udp.requests.findByToken(72).?.id();
    var response = query;
    std.mem.writeInt(u16, response[0..2], answered_id, .big);
    response[2] = 0x81;
    var client_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try compat_socket.getsockname(udp.connection.socket_fd.?, client_addr.sockaddrMut(), &client_addr.len);
    _ = try compat_net.sendto(server_fd, &response, 0, client_addr.sockaddrConst(), client_addr.len);
    try compat_net.waitReadable(udp.connection.socket_fd.?, 1000);
    try driver.onEvent(deadline_ns, .{ .readable = true, .writable = false }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 72), out.items[0].token);
    try std.testing.expect(out.items[0].err == null);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 71), out.items[1].token);
    try std.testing.expectEqual(error.Timeout, out.items[1].err.?);
    try std.testing.expectEqual(@as(usize, 0), udp.requests.live_count);
}

test "outbound.dns_client: doq and doh3 cores expose idle zero state without network" {
    const allocator = std.testing.allocator;

    var doq = try doq_client.DoqClient.init(std.testing.io, allocator, .{
        .protocol = .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer doq.deinit();

    try std.testing.expect(doq.idleExpiredForMetrics());
    try std.testing.expectEqual(@as(usize, 0), doq.readyCount());
    try std.testing.expectEqual(@as(?u64, null), doq.nextDeadlineNs());
    try std.testing.expect(doq.pollFd() == null);
    try std.testing.expectError(error.InvalidDnsPacket, doq.submitAsync("x", compat_time.monotonicNs() + std.time.ns_per_s));

    var doh3 = try doh3_client.Doh3Client.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer doh3.deinit();

    try std.testing.expect(doh3.idleExpiredForMetrics());
    try std.testing.expectEqual(@as(usize, 0), doh3.readyCount());
    try std.testing.expectEqual(@as(?u64, null), doh3.nextDeadlineNs());
    try std.testing.expect(doh3.pollFd() == null);
}

test "outbound.dns_client: every factory protocol accepts owner retirement before I/O" {
    const Callback = struct {
        fn retire(context: *anyopaque, fd: compat_socket.socket_t) bool {
            _ = fd;
            const calls: *usize = @ptrCast(@alignCast(context));
            calls.* += 1;
            return false;
        }
    };
    var calls: usize = 0;
    inline for (.{ .udp, .tcp, .dot, .doh1, .doh2, .doh3, .doq, .doh }) |protocol_tag| {
        const driver = try client_factory.createAsyncDriver(std.testing.io, std.testing.allocator, .{
            .protocol = protocol_tag,
            .request_capacity = 4,
            .address = "127.0.0.1",
            .port = 853,
            .tls_config = tlsConfig(),
        });
        defer driver.deinit();
        try driver.bindRetirement(.{ .context = &calls, .retire_fn = Callback.retire });
        try std.testing.expect(driver.pollFd() == null);
    }
    try std.testing.expectEqual(@as(usize, 0), calls);
}

test "UDP sent cancellation and timeout preserve quarantine without allocating" {
    const dns_client = @import("wizdns").internals.outbound.dns_client;
    const allocator = std.testing.allocator;
    const udp = try dns_client.udp.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = 53,
        .request_capacity = 4,
    });
    defer udp.asDriver().deinit();
    var out: std.ArrayList(dns_client.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    for (0..4) |i| {
        try udp.asDriver().submit(.{ .token = i, .request_id = @splat('Q'), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = 1000 }, allocator);
        const id = udp.requests.findByToken(i).?.id();
        udp.requests.markSent(udp.requests.findById(id).?);
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
        udp.requests.allocator = failing.allocator();
        defer udp.requests.allocator = allocator;
        if (i % 2 == 0) udp.asDriver().cancel(i) else try udp.requests.appendTimeout(udp.requests.findById(id).?, 1, allocator, &out);
        try std.testing.expect(!failing.has_induced_failure);
        try std.testing.expect((udp.requests.ids.get(id) != null));
        try std.testing.expectEqual(@as(usize, 0), udp.requests.live_count);
        udp.requests.allocator = allocator;
    }
    try std.testing.expectError(error.UpstreamBusy, udp.asDriver().submit(.{ .token = 5, .request_id = @splat('Q'), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = 1000 }, allocator));
    udp.requests.clearTombstones();
    try std.testing.expect(udp.requests.deadlines.peek() == null);
}
