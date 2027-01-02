// Ingress metrics http tests.

const std = @import("std");
const wizdns = @import("wizdns");
const ti = @import("wizdns").internals;

const metrics_http = wizdns.ingress.metrics_http;
const metrics_http_response = ti.ingress.metrics_http.response;
const config_types = wizdns.config.types;
const metrics_lib = wizdns.observability.metrics;
const compat = wizdns.platform.compat;
const compat_net = compat.net;
const compat_poll = compat.poll;
const compat_signal = compat.signal;
const compat_socket = compat.socket;
const startup = wizdns.runtime.startup_latch;
const dns_resolve = compat.dns_resolve;
const process = @import("../../support/core/process_runner.zig");

fn initCollector() !*metrics_lib.MetricsCollector {
    const listeners = [_]config_types.Listener{.{
        .name = "udp-main",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 5353,
    }};
    return metrics_lib.MetricsCollector.init(std.testing.io, std.testing.allocator, &listeners, &.{}, &.{});
}

test "ingress.metrics_http: parse request path" {
    try std.testing.expectEqualStrings("/metrics", try metrics_http_response.parseRequestPath("GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"));
    try std.testing.expectEqualStrings("/stats", try metrics_http_response.parseRequestPath("GET /stats HTTP/1.1\r\n\r\n"));
}

test "ingress.metrics_http: parse request path rejects invalid methods and malformed requests" {
    try std.testing.expectError(error.MethodNotAllowed, metrics_http_response.parseRequestPath("POST /metrics HTTP/1.1\r\n\r\n"));
    try std.testing.expectError(error.InvalidHttpRequest, metrics_http_response.parseRequestPath("GET /metrics\r\n\r\n"));
    try std.testing.expectError(error.InvalidHttpRequest, metrics_http_response.parseRequestPath("GET /metrics HTTP/2\r\n\r\n"));
    try std.testing.expectError(error.InvalidHttpRequest, metrics_http_response.parseRequestPath("GET /metrics HTTP/1.1 extra\r\n\r\n"));
    try std.testing.expectError(error.InvalidHttpRequest, metrics_http_response.parseRequestPath("BROKEN"));
}

test "ingress.metrics_http: method not allowed advertises GET" {
    const collector = try initCollector();
    defer collector.deinit();

    var response: std.ArrayList(u8) = .empty;
    defer response.deinit(std.testing.allocator);
    var response_off: usize = 0;
    try metrics_http_response.prepareResponse(
        std.testing.allocator,
        &response,
        &response_off,
        collector,
        "POST /metrics HTTP/1.1\r\n\r\n",
        "test.metrics_http",
    );
    try std.testing.expect(std.mem.find(u8, response.items, "\r\nAllow: GET\r\n") != null);
}

test "ingress.metrics_http: snapshot routes reset the response and match the media type" {
    const collector = try initCollector();
    defer collector.deinit();
    var response: std.ArrayList(u8) = .empty;
    defer response.deinit(std.testing.allocator);

    const Case = struct { request: []const u8, media: []const u8, prefix: []const u8 };
    for ([_]Case{
        .{ .request = "GET /metrics HTTP/1.1\r\n\r\n", .media = "text/plain; version=0.0.4; charset=utf-8", .prefix = "# HELP wizdns_info " },
        .{ .request = "GET /stats HTTP/1.1\r\n\r\n", .media = "application/json", .prefix = "{\"server\":" },
    }) |case| {
        var offset: usize = 17;
        try metrics_http_response.prepareResponse(std.testing.allocator, &response, &offset, collector, case.request, "test.metrics_http");
        try std.testing.expectEqual(0, offset);
        const head, const body = std.mem.cut(u8, response.items, "\r\n\r\n") orelse return error.InvalidHttpResponse;
        try std.testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.find(u8, head, case.media) != null);
        try std.testing.expect(std.mem.startsWith(u8, body, case.prefix));
    }
}

test "ingress.metrics_http: route classification" {
    try std.testing.expectEqual(metrics_http_response.Route.metrics, metrics_http_response.routeForPath("/metrics"));
    try std.testing.expectEqual(metrics_http_response.Route.stats, metrics_http_response.routeForPath("/stats"));
    try std.testing.expectEqual(metrics_http_response.Route.not_found, metrics_http_response.routeForPath("/health"));
    try std.testing.expectEqual(metrics_http_response.Route.not_found, metrics_http_response.routeForPath("/unknown"));
}

fn connectLoopback(addr: dns_resolve.Address) !compat_socket.socket_t {
    const sock = try compat_socket.socketNonBlockingCloseOnExec(addr.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    errdefer compat_socket.close(sock);
    compat_socket.connect(sock, addr.sockaddrConst(), addr.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        else => return err,
    };
    try compat_net.waitConnect(sock, compat_net.makeDeadlineNs(1000));
    return sock;
}

fn recvSomeWithin(sock: compat_socket.socket_t, timeout_ms: i32, buf: []u8) ![]const u8 {
    const deadline = compat_net.makeDeadlineNs(@intCast(timeout_ms));
    var used: usize = 0;
    while (used < buf.len) {
        try compat_net.waitSocketUntil(sock, @intCast(compat_poll.POLL.IN), deadline);
        const n = compat_net.recv(sock, buf[used..], 0) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        used += n;
        if (std.mem.find(u8, buf[0..used], "\r\n") != null) return buf[0..used];
    }
    return error.InvalidHttpResponse;
}

fn runMetricsServer(addr: dns_resolve.Address, collector: *metrics_lib.MetricsCollector, latch: *startup.StartupLatch, allocator: std.mem.Allocator, out_err: *?anyerror) void {
    metrics_http.runWithStartupLatch(addr, collector, latch, allocator) catch |err| {
        out_err.* = err;
        if (latch.ready_count.load(.acquire) == 0) latch.markFailed();
    };
}

test "ingress.metrics_http: slow client does not block stats request" {
    try compat_signal.init();
    defer compat_signal.deinit();

    const allocator = std.testing.allocator;
    const collector = try initCollector();
    defer collector.deinit();

    const port = try process.pickEphemeralTcpPort();
    const addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    var latch = try startup.StartupLatch.init();
    defer latch.deinit();
    var server_err: ?anyerror = null;
    const server = try std.Thread.spawn(.{}, runMetricsServer, .{ addr, collector, &latch, allocator, &server_err });
    var server_joined = false;
    defer {
        if (!server_joined) {
            compat_signal.requestStop();
            server.join();
        }
    }

    try latch.waitForCount(1, startup.DEFAULT_WAIT_TIMEOUT_MS);
    const slow_sock = try connectLoopback(addr);
    defer compat_socket.close(slow_sock);
    try compat_net.sendAll(slow_sock, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n", compat_net.makeDeadlineNs(1000));

    // Leave an idle connection open through listener shutdown.
    const idle_sock = try connectLoopback(addr);
    defer compat_socket.close(idle_sock);

    const stats_sock = try connectLoopback(addr);
    defer compat_socket.close(stats_sock);
    try compat_net.sendAll(stats_sock, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n", compat_net.makeDeadlineNs(1000));

    var buf: [256]u8 = undefined;
    const response = try recvSomeWithin(stats_sock, 1000, &buf);
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK"));

    var pending = [_]compat_poll.pollfd{.{ .fd = slow_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 0), try compat_poll.poll(&pending, 100));
    try compat_net.sendAll(slow_sock, "\r\n", compat_net.makeDeadlineNs(1000));
    const metrics_response = try recvSomeWithin(slow_sock, 1000, &buf);
    try std.testing.expect(std.mem.startsWith(u8, metrics_response, "HTTP/1.1 200 OK"));

    compat_signal.requestStop();
    server.join();
    server_joined = true;
    try std.testing.expect(server_err == null);
    var idle = [_]compat_poll.pollfd{.{ .fd = idle_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 }};
    try std.testing.expectEqual(1, try compat_poll.poll(&idle, 1000));
    try std.testing.expectEqual(0, try compat_net.recv(idle_sock, &buf, 0));
}

test "ingress.metrics_http: oversized request headers return 431" {
    try compat_signal.init();
    defer compat_signal.deinit();

    const allocator = std.testing.allocator;
    const collector = try initCollector();
    defer collector.deinit();

    const port = try process.pickEphemeralTcpPort();
    const addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    var latch = try startup.StartupLatch.init();
    defer latch.deinit();
    var server_err: ?anyerror = null;
    const server = try std.Thread.spawn(.{}, runMetricsServer, .{ addr, collector, &latch, allocator, &server_err });
    var server_joined = false;
    defer {
        if (!server_joined) {
            compat_signal.requestStop();
            server.join();
        }
    }

    try latch.waitForCount(1, startup.DEFAULT_WAIT_TIMEOUT_MS);
    const sock = try connectLoopback(addr);
    defer compat_socket.close(sock);

    var request: [4096]u8 = undefined;
    @memset(&request, 'A');
    const prefix = "GET /stats HTTP/1.1\r\nX-Large: ";
    @memcpy(request[0..prefix.len], prefix);
    try compat_net.sendAll(sock, &request, compat_net.makeDeadlineNs(1000));

    var buf: [256]u8 = undefined;
    const response = try recvSomeWithin(sock, 1000, &buf);
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 431 Request Header Fields Too Large"));

    compat_signal.requestStop();
    server.join();
    server_joined = true;
    try std.testing.expect(server_err == null);
}

test "ingress.metrics_http: listener failure requests process stop" {
    try compat_signal.init();
    defer compat_signal.deinit();

    const bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const occupied = try compat_socket.socket(bind_addr.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    defer compat_socket.close(occupied);
    try @import("../../support/core/port_reservation.zig").configureReservation(occupied);
    try compat_socket.bind(occupied, bind_addr.sockaddrConst(), bind_addr.getOsSockLen());
    try compat_socket.listen(occupied, 1);

    var local_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var local_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
    try compat_socket.getsockname(occupied, @ptrCast(&local_storage), &local_len);
    const occupied_addr = dns_resolve.Address{ .storage = local_storage, .len = local_len };

    const collector = try initCollector();
    defer collector.deinit();

    var startup_latch = try wizdns.runtime.startup_latch.StartupLatch.init();
    defer startup_latch.deinit();
    metrics_http.runSafeWithStartupLatch(occupied_addr, collector, &startup_latch, std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 1), startup_latch.failed_count.load(.acquire));
    try std.testing.expect(compat_signal.shouldStop());
}
