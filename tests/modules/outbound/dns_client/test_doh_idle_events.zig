// Idle DoH connections process protocol input and TLS closure without DNS requests.
const std = @import("std");
const wizdns = @import("wizdns");
const tls = wizdns.internals.transport.tls.context;
const drivers = wizdns.internals.outbound.dns_client;
const compat = wizdns.platform.compat;
const h2 = wizdns.platform.bindings.http2;
const tlsWriteAll = wizdns.internals.transport.io.stream.tlsWriteAll;
const waitForPeerWrites = @import("../../../support/platform/tls_socket.zig").waitForPeerWrites;
const tmpdir = @import("../../../support/core/tmpdir.zig");
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;

fn serverContext(tmp: *tmpdir.Tmp, alpn: []const u8) !tls.TLSContext {
    const allocator = std.testing.allocator;
    try tmpdir.writeFile(tmp.dir(), "cert.pem", @embedFile("../../../fixtures/tls/server.crt"));
    try tmpdir.writeFile(tmp.dir(), "key.pem", @embedFile("../../../fixtures/tls/server.key"));
    const cert = try tmp.pathAlloc(allocator, "cert.pem");
    defer allocator.free(cert);
    const key = try tmp.pathAlloc(allocator, "key.pem");
    defer allocator.free(key);
    return tls.TLSContext.init(allocator, .{ .cert_file = cert, .key_file = key, .alpn_protocols = &.{alpn} }, true);
}

fn connectPeer(client: anytype, server_ctx: *tls.TLSContext) !tls.TLSSession {
    const pair = try TcpPair.init();
    client.socket_fd = pair.local;
    errdefer compat.socket.close(pair.peer);
    try compat.socket.setTcpNoDelay(pair.peer, true);
    client.tls_session = try tls.TLSSession.init(&client.tls_ctx.?, pair.local, "localhost");
    var server = try tls.TLSSession.init(server_ctx, pair.peer, null);
    errdefer server.deinit();
    _ = try @import("../../../support/tls/nonblocking_pair.zig").handshake(&client.tls_session.?, &server);
    return server;
}

test "DoH1 idle driver retains healthy TLS and retires EOF or unsolicited plaintext" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    var server_ctx = try serverContext(&tmp, "http/1.1");
    defer server_ctx.deinit();
    for ([_]bool{ false, true }) |send_plaintext| {
        const driver = try drivers.doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
            .protocol = .doh1,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        var server = try connectPeer(&driver.client, &server_ctx);
        defer compat.socket.close(server.socket_fd);
        defer server.deinit();
        try std.testing.expectEqualStrings("http/1.1", server.getSelectedAlpn());
        driver.client.phase = .active;
        driver.client.connected = true;
        driver.client.last_used_ns = compat.time.monotonicNs();
        const watch = driver.asDriver().pollFd() orelse return error.MissingIdleWatch;
        try std.testing.expect(watch.interest.read and !watch.interest.write);
        var out: std.ArrayList(drivers.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        // A speculative read may consume TLS control records but must retain a healthy connection.
        try driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .readable = true, .writable = false }, allocator, &out);
        try std.testing.expect(driver.client.socket_fd != null);
        try std.testing.expect(driver.asDriver().pollFd().?.interest.read);
        if (send_plaintext) {
            try tlsWriteAll(&server, "x", 1000);
        } else {
            server.shutdownGracefully() catch |err| switch (err) {
                error.WouldBlockRead, error.WouldBlockWrite => {},
                else => return err,
            };
        }
        const deadline = compat.time.monotonicNs() + 2 * std.time.ns_per_s;
        while (driver.client.socket_fd != null) {
            if (compat.time.monotonicNs() >= deadline) return error.CloseTimeout;
            try compat.net.waitSocketUntil(driver.client.socket_fd.?, @intCast(compat.poll.POLL.IN), deadline);
            try driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .readable = send_plaintext, .terminal = !send_plaintext }, allocator, &out);
        }
        try std.testing.expect(driver.asDriver().pollFd() == null);
        try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try driver.asDriver().onEvent(compat.time.monotonicNs(), .{}, allocator, &out);
        try std.testing.expect(driver.client.socket_fd == null);
    }
}

test "DoH2 idle driver acknowledges control frames and closes on TLS EOF without DNS requests" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    var server_ctx = try serverContext(&tmp, "h2");
    defer server_ctx.deinit();
    const driver = try drivers.doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .insecure_skip_verify = true },
    });
    defer driver.asDriver().deinit();
    var server = try connectPeer(&driver.client, &server_ctx);
    defer compat.socket.close(server.socket_fd);
    defer server.deinit();
    try std.testing.expectEqualStrings("h2", server.getSelectedAlpn());
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&driver.client.callbacks));
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&driver.client.session, driver.client.callbacks, &driver.client, null));
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_settings(driver.client.session, 0, null, 0));
    driver.client.connected = true;
    driver.client.phase = .active;
    driver.client.last_used_ns = compat.time.monotonicNs();

    const watch = driver.asDriver().pollFd() orelse return error.MissingIdleWatch;
    try std.testing.expect(watch.interest.read and watch.interest.write);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
    // SETTINGS followed by PING on stream zero; no DNS stream is submitted.
    const frames = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 8, 6, 0, 0, 0, 0, 0 } ++ "idleping".*;
    try tlsWriteAll(&server, frames[0..9], 1000);
    try tlsWriteAll(&server, frames[9..], 1000);
    try waitForPeerWrites(allocator, &server, &driver.client.tls_session.?, 1000);
    const ping_ack = [_]u8{ 0, 0, 8, 6, 1, 0, 0, 0, 0 } ++ "idleping".*;
    var received: [4096]u8 = undefined;
    var used: usize = 0;
    var out: std.ArrayList(drivers.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    // One readiness notification must consume both records, even when SSL_pending is zero between them.
    try driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .readable = true, .writable = true }, allocator, &out);
    const reply_deadline = compat.time.monotonicNs() + 2 * std.time.ns_per_s;
    while (std.mem.find(u8, received[0..used], &ping_ack) == null) {
        if (compat.time.monotonicNs() >= reply_deadline) return error.ControlReplyTimeout;
        const n = server.read(received[used..]) catch |err| switch (err) {
            error.WouldBlockRead, error.WouldBlockWrite => {
                const interest: u32 = if (err == error.WouldBlockRead) @intCast(compat.poll.POLL.IN) else @intCast(compat.poll.POLL.OUT);
                try compat.net.waitSocketUntil(server.socket_fd, interest, reply_deadline);
                continue;
            },
            else => return err,
        };
        if (n == 0 or used + n == received.len) return error.InvalidControlReply;
        used += n;
    }
    const idle_watch = driver.asDriver().pollFd() orelse return error.MissingIdleWatch;
    try std.testing.expect(idle_watch.interest.read and !idle_watch.interest.write);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    server.shutdownGracefully() catch |err| switch (err) {
        error.WouldBlockRead, error.WouldBlockWrite => {},
        else => return err,
    };
    const close_deadline = compat.time.monotonicNs() + 2 * std.time.ns_per_s;
    while (driver.client.socket_fd != null) {
        if (compat.time.monotonicNs() >= close_deadline) return error.CloseTimeout;
        try compat.net.waitSocketUntil(driver.client.socket_fd.?, @intCast(compat.poll.POLL.IN), close_deadline);
        _ = driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .terminal = true }, allocator, &out) catch |err| switch (err) {
            error.ConnectionClosed => break,
            else => return err,
        };
    }
    try std.testing.expect(driver.client.socket_fd == null);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "DoH idle deadlines retire TLS connections and exclude buffered HTTP2 output" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    inline for (.{ drivers.doh1_driver.Doh1AsyncDriver, drivers.doh2_driver.DohAsyncDriver }) |Driver| {
        const is_h2 = Driver == drivers.doh2_driver.DohAsyncDriver;
        var server_ctx = try serverContext(&tmp, if (is_h2) "h2" else "http/1.1");
        defer server_ctx.deinit();
        const driver = try Driver.init(std.testing.io, allocator, .{
            .protocol = if (is_h2) .doh2 else .doh1,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        var server = try connectPeer(&driver.client, &server_ctx);
        defer compat.socket.close(server.socket_fd);
        defer server.deinit();
        if (is_h2) {
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&driver.client.callbacks));
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&driver.client.session, driver.client.callbacks, &driver.client, null));
        }
        driver.client.connected = true;
        driver.client.phase = .active;
        driver.client.last_used_ns = compat.time.monotonicNs();
        const api = driver.asDriver();
        const deadline = api.nextDeadlineNs() orelse return error.MissingIdleDeadline;
        const duration = deadline - driver.client.last_used_ns;
        try std.testing.expect(duration > 0);
        try std.testing.expectEqual(deadline, api.nextDeadlineNs().?);
        try std.testing.expect(driver.client.socket_fd != null);
        if (is_h2) {
            try driver.client.pending_send.append(allocator, 0);
            try std.testing.expect(api.nextDeadlineNs() == null);
            const last_used = driver.client.last_used_ns;
            driver.client.last_used_ns = 0;
            try std.testing.expect(!driver.client.idleExpiredForMetrics());
            driver.client.last_used_ns = last_used;
            driver.client.pending_send.clearRetainingCapacity();
        }
        var out: std.ArrayList(drivers.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try api.onTimeout(deadline - 1, allocator, &out);
        try std.testing.expect(driver.client.socket_fd != null);
        // Protocol output may refresh activity; use the current advertised deadline.
        const current_deadline = api.nextDeadlineNs().?;
        try api.onTimeout(current_deadline, allocator, &out);
        try std.testing.expect(driver.client.socket_fd == null);
        try std.testing.expect(api.pollFd() == null);
        try std.testing.expect(api.nextDeadlineNs() == null);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try api.onTimeout(current_deadline, allocator, &out);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
    }
}

test "DoH1 response split across TLS records completes on one readiness notification" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    var server_ctx = try serverContext(&tmp, "http/1.1");
    defer server_ctx.deinit();
    const driver = try drivers.doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh1,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .insecure_skip_verify = true },
    });
    defer driver.asDriver().deinit();
    var server = try connectPeer(&driver.client, &server_ctx);
    defer compat.socket.close(server.socket_fd);
    defer server.deinit();
    driver.client.phase = .active;
    driver.client.connected = true;
    driver.client.last_used_ns = compat.time.monotonicNs();
    try driver.asDriver().submit(.{ .token = 9, .request_id = @splat(0), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = compat.time.monotonicNs() + 5 * std.time.ns_per_s }, allocator);
    var out: std.ArrayList(drivers.async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    try driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .writable = true }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    const header = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 2\r\n\r\n";
    try tlsWriteAll(&server, header, 1000);
    try tlsWriteAll(&server, &.{ 0, 0 }, 1000);
    try waitForPeerWrites(allocator, &server, &driver.client.tls_session.?, 1000);
    try driver.asDriver().onEvent(compat.time.monotonicNs(), .{ .readable = true }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expect(out.items[0].err == null);
    try std.testing.expectEqual(@as(u64, 9), out.items[0].token);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, out.items[0].body.slice());
}
