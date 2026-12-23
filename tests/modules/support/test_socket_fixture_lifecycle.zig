// Stream fixtures release failed initialization and keep shutdown and sequential sessions bounded.
const std = @import("std");
const async_query = @import("../../support/dns/async_query.zig");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const socket = compat.socket;
const port_reservation = @import("../../support/core/port_reservation.zig");
const socks5 = wizdns.internals.transport.socks5;
const socks_io = wizdns.internals.transport.socks5_address;
const Proxy = @import("../../cases/support/socks5_proxy_server.zig").Socks5ProxyServer;
const stream_io = @import("../../cases/support/dns_client_runtime.zig");
const DotServer = @import("../../cases/support/upstream_fakes.zig").DotUpstreamServer;
const tmpdir = @import("../../support/core/tmpdir.zig");

test "support: stream fixture cleanup releases ownership once and leaves later sockets usable" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try @import("../../support/tls/fixtures.zig").writeDefaultTlsFixtures(&tmp);
    const cert = try tmp.pathAlloc(std.testing.allocator, "server.crt");
    defer std.testing.allocator.free(cert);
    const key = try tmp.pathAlloc(std.testing.allocator, "server.key");
    defer std.testing.allocator.free(key);
    const TcpServer = @import("../../cases/support/upstream_fakes.zig").TcpUpstreamServer;
    const HttpServer = @import("../../cases/support/http_fixture_server.zig").SequencedHttpServer;
    inline for (.{ TcpServer, DotServer, HttpServer, Proxy }) |Server| {
        var server: Server = .{};
        if (Server == HttpServer) {
            try server.init(std.testing.allocator, &.{.{ .body = "ok" }});
        } else if (Server == DotServer) {
            try server.init(0, cert, key, 3);
        } else if (Server == Proxy) {
            try server.init(null);
        } else try server.init(0, 3);
        defer server.deinit();
        try std.testing.expect(!try port_reservation.allowsReuseBind(server.port, true));
        const original_port = server.port;
        const original_listener = server.listen_fd;
        if (Server == HttpServer) {
            try std.testing.expectError(error.AlreadyRunning, server.init(std.testing.allocator, &.{.{ .body = "changed" }}));
            try std.testing.expectError(error.AlreadyRunning, server.init(std.testing.allocator, &.{}));
            try std.testing.expectEqualStrings("ok", server.responses[0].body);
        } else if (Server == DotServer) {
            try std.testing.expectError(error.AlreadyRunning, server.init(0, cert, key, 3));
        } else if (Server == Proxy) {
            try std.testing.expectError(error.AlreadyRunning, server.init(null));
        } else if (Server == TcpServer) {
            try std.testing.expectError(error.AlreadyRunning, server.init(0, 3));
        }
        try std.testing.expectEqual(original_port, server.port);
        try std.testing.expectEqual(original_listener, server.listen_fd);
        server.deinit();
        try std.testing.expect(server.thread == null);
        try std.testing.expect(server.listen_fd == null);
        if (Server == DotServer) try std.testing.expect(server.tls_ctx == null);
        const later = try socket.socket(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
        defer socket.close(later);
        server.deinit();
        try socket.setNonBlocking(later, true);
    }
}

fn listen(address: *compat.dns_resolve.Address) !socket.socket_t {
    const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    errdefer socket.close(fd);
    try port_reservation.configureReservation(fd);
    try socket.bind(fd, address.sockaddrConst(), address.getOsSockLen());
    try socket.listen(fd, 4);
    try socket.getsockname(fd, address.sockaddrMut(), &address.len);
    return fd;
}

fn connect(port: u16, receive_bytes: ?usize) !socket.socket_t {
    const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    errdefer socket.close(fd);
    if (receive_bytes) |bytes| try socket.setRecvBufferBytes(fd, bytes);
    const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    socket.connect(fd, address.sockaddrConst(), address.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        else => return err,
    };
    try compat.net.waitConnect(fd, compat.net.makeDeadlineNs(2000));
    return fd;
}

test "support: SOCKS5 fixture accepts another tunnel after peer EOF" {
    var proxy = Proxy{};
    try proxy.init(null);
    defer proxy.deinit();
    var target = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listener = try listen(&target);
    defer socket.close(listener);
    const config = socks5.ProxyConfig{ .address = "127.0.0.1", .port = proxy.port };
    for (0..2) |i| {
        const client = if (i == 0)
            try socks5.connectViaSocks5(std.testing.allocator, config, target, 2000)
        else
            try socks5.connectViaSocks5Host(std.testing.allocator, config, "127.0.0.1", target.getPort(), 2000);
        defer socket.close(client);
        try compat.net.waitReadable(listener, 2000);
        const peer = try socket.accept(listener, null, null);
        defer socket.close(peer);
        try socket.setNonBlocking(peer, true);
        const deadline = compat.net.makeDeadlineNs(2000);
        try socks_io.sendAll(client, "request", deadline);
        var request: [7]u8 = undefined;
        try socks_io.recvExact(peer, &request, deadline);
        try std.testing.expectEqualStrings("request", &request);
        try socks_io.sendAll(peer, "reply", deadline);
        var reply: [5]u8 = undefined;
        try socks_io.recvExact(client, &reply, deadline);
        try std.testing.expectEqualStrings("reply", &reply);
    }
    try std.testing.expectEqual(@as(u32, 2), proxy.connectCount());
}

test "support: SOCKS5 fixture stops while a client leaves a command incomplete" {
    var proxy = Proxy{};
    try proxy.init(null);
    var running = true;
    defer if (running) proxy.deinit();
    const fd = try connect(proxy.port, null);
    defer socket.close(fd);
    const deadline = compat.net.makeDeadlineNs(2000);
    try socks_io.sendAll(fd, "\x05\x01\x00", deadline);
    var reply: [2]u8 = undefined;
    try socks_io.recvExact(fd, &reply, deadline);
    try std.testing.expectEqualSlices(u8, "\x05\x00", &reply);
    try socks_io.sendAll(fd, "\x05", deadline);
    const start = compat.time.monotonicNs();
    proxy.deinit();
    running = false;
    try std.testing.expect(compat.time.monotonicNs() - start < 3 * std.time.ns_per_s);
}

test "support: DoT fixture rolls back its TLS context when the port is occupied" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try @import("../../support/tls/fixtures.zig").writeDefaultTlsFixtures(&tmp);
    const cert = try tmp.pathAlloc(std.testing.allocator, "server.crt");
    defer std.testing.allocator.free(cert);
    const key = try tmp.pathAlloc(std.testing.allocator, "server.key");
    defer std.testing.allocator.free(key);
    var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listener = try listen(&address);
    defer socket.close(listener);
    var server = DotServer{};
    if (server.init(address.getPort(), cert, key, 3)) |_| {
        server.deinit();
        return error.ExpectedOccupiedPortFailure;
    } else |err| {
        if (!socket.isBindConflict(err)) return err;
    }
    defer server.deinit();
    try std.testing.expect(server.tls_ctx == null);
    try std.testing.expect(server.thread == null);
    try std.testing.expect(server.listen_fd == null);
}

test "support: plain stream fixture reads time out while an idle peer remains open" {
    const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
    defer pair.deinit();
    var byte: [1]u8 = undefined;
    try std.testing.expectError(error.Timeout, stream_io.recvExact(pair.local, &byte, compat.net.makeDeadlineNs(100)));
}

test "support: TCP upstream fixture stops while a peer leaves a DNS frame incomplete" {
    var server = @import("../../cases/support/upstream_fakes.zig").TcpUpstreamServer{};
    try server.init(0, 3);
    var running = true;
    defer if (running) server.deinit();
    const fd = try connect(server.port, null);
    defer socket.close(fd);
    try stream_io.sendAll(fd, "\x00", compat.net.makeDeadlineNs(2000));
    const start = compat.time.monotonicNs();
    server.deinit();
    running = false;
    try std.testing.expect(compat.time.monotonicNs() - start < 2 * std.time.ns_per_s);
}

test "support: case TCP timeout is bounded while the peer leaves the response open" {
    var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listener = try listen(&address);
    defer socket.close(listener);
    const transport = @import("../../cases/support/case_transport.zig");
    try transport.runSingleQuery(.{ .protocol = "tcp", .qname = "timeout.fixture.test", .timeout_ms = 100 }, .{ .timeout = true }, .{ .udp = 0, .tcp = address.getPort(), .dot = 0, .doh = 0, .doh3 = 0, .doq = 0 }, 0xD505);
}

test "support: HTTP response fixture stops while a client does not read a large body" {
    const http = @import("../../cases/support/http_fixture_server.zig");
    const body = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(body);
    @memset(body, 'x');
    var server: http.SequencedHttpServer = .{};
    try server.init(std.testing.allocator, &.{.{ .body = body }});
    var running = true;
    defer if (running) server.deinit();
    const fd = try connect(server.port, 1024);
    defer socket.close(fd);
    const deadline = compat.net.makeDeadlineNs(2000);
    try stream_io.sendAll(fd, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", deadline);
    while (server.request_total.load(.seq_cst) == 0) {
        if (compat.time.monotonicNs() >= deadline.?) return error.HttpRequestNotObserved;
        compat.time.sleepNs(std.time.ns_per_ms);
    }
    const start = compat.time.monotonicNs();
    server.deinit();
    running = false;
    try std.testing.expect(compat.time.monotonicNs() - start < 2 * std.time.ns_per_s);
    try std.testing.expectEqual(@as(u32, 1), server.request_total.load(.seq_cst));
}

const DatagramServer = struct {
    fd: socket.socket_t,
    response: []const u8,
    failure: ?anyerror = null,
    requests: u32 = 0,

    fn run(self: *DatagramServer) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    fn serve(self: *DatagramServer) !void {
        const deadline = compat.net.makeDeadlineNs(2000);
        try compat.net.waitSocketUntil(self.fd, @intCast(compat.poll.POLL.IN), deadline);
        var request: [512]u8 = undefined;
        var from = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        _ = try compat.net.recvfrom(self.fd, &request, 0, from.sockaddrMut(), &from.len);
        self.requests += 1;
        try std.testing.expectEqual(self.response.len, try compat.net.sendto(self.fd, self.response, 0, from.sockaddrConst(), from.getOsSockLen()));
    }
};

test "support: UDP fixture client receives a datagram larger than 4096 bytes in one request" {
    const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(fd);
    var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try socket.bind(fd, address.sockaddrConst(), address.getOsSockLen());
    try socket.getsockname(fd, address.sockaddrMut(), &address.len);
    const expected: [8192]u8 = @splat('x');
    var server: DatagramServer = .{ .fd = fd, .response = &expected };
    const thread = try std.Thread.spawn(.{}, DatagramServer.run, .{&server});
    {
        defer thread.join();
        const response = try @import("../../support/dns/dns_query_client.zig").queryDnsOverUdp(address.getPort(), "large.fixture.test", 1, 0xD504, 3000, std.testing.allocator);
        defer std.testing.allocator.free(response);
        try std.testing.expectEqualSlices(u8, &expected, response);
    }
    try std.testing.expect(server.failure == null);
    try std.testing.expectEqual(@as(u32, 1), server.requests);
}

test "support: TCP and DoT fixtures accept full padded DNS queries and remain usable afterward" {
    const allocator = std.testing.allocator;
    const query = try stream_io.buildDnsQuery(allocator, 0xD506, "padded.stream.fixture.test", 1);
    defer allocator.free(query);
    var builder = stream_io.dns.edns.EdnsOptBuilder.init(allocator);
    defer builder.deinit();
    const padding = try allocator.alloc(u8, 8192);
    @memset(padding, 0);
    try builder.addOption(.PADDING, padding);
    const opt = try builder.build();
    defer opt.deinitOwned(allocator);
    const padded = try stream_io.dns.modifyEdns(query, &opt, allocator);
    defer allocator.free(padded);

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try @import("../../support/tls/fixtures.zig").writeDefaultTlsFixtures(&tmp);
    const cert = try tmp.pathAlloc(allocator, "server.crt");
    defer allocator.free(cert);
    const key = try tmp.pathAlloc(allocator, "server.key");
    defer allocator.free(key);
    var tcp = @import("../../cases/support/upstream_fakes.zig").TcpUpstreamServer{};
    try tcp.init(0, 3);
    defer tcp.deinit();
    var dot = DotServer{};
    try dot.init(0, cert, key, 3);
    defer dot.deinit();

    for ([_]bool{ false, true }) |is_tls| {
        var driver = try stream_io.client_factory.createAsyncDriver(std.testing.io, allocator, .{
            .protocol = if (is_tls) .dot else .tcp,
            .request_capacity = 2,
            .address = "127.0.0.1",
            .port = if (is_tls) dot.port else tcp.port,
            .tls_config = if (is_tls) .{ .insecure_skip_verify = true } else null,
            .timeout_ms = 2000,
        });
        defer driver.deinit();
        for ([_][]const u8{ padded, query }) |packet| {
            const response = try async_query.query(driver, packet, allocator, 2000, 1, "E2EQ0001".*);
            defer allocator.free(response);
            const header = try stream_io.dns.parseHeader(response);
            try std.testing.expectEqual(@as(u16, 0xD506), header.id);
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
        }
    }
}

test "support: HTTP fixture rejects an empty response sequence before opening a listener" {
    var server: @import("../../cases/support/http_fixture_server.zig").SequencedHttpServer = .{};
    if (server.init(std.testing.allocator, &.{})) |_| {
        server.deinit();
        return error.ExpectedEmptyResponseSequenceFailure;
    } else |err| try std.testing.expectEqual(error.EmptyResponseSequence, err);
    defer server.deinit();
    try std.testing.expect(server.thread == null);
    try std.testing.expect(server.listen_fd == null);
    try std.testing.expectEqual(@as(u16, 0), server.port);
}

test "support: HTTP fixture recovers from failed initialization and restarts with a fresh script" {
    const HttpServer = @import("../../cases/support/http_fixture_server.zig").SequencedHttpServer;
    const client = @import("../../support/core/http_client.zig");
    var server: HttpServer = .{};
    server.deinit();
    try std.testing.expectError(error.EmptyResponseSequence, server.init(std.testing.allocator, &.{}));
    server.deinit();
    for ([_][]const u8{ "first", "fresh" }) |body| {
        try server.init(std.testing.allocator, &.{.{ .body = body }});
        defer server.deinit();
        var response = try client.httpGet(server.port, "/", 5000, std.testing.allocator);
        defer response.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u16, 200), response.status_code);
        try std.testing.expectEqualStrings(body, response.body);
        try std.testing.expectEqual(@as(u32, 1), server.request_total.load(.seq_cst));
        server.deinit();
        try std.testing.expect(server.thread == null);
        try std.testing.expect(server.listen_fd == null);
    }
}
