// Transport context tests.

const std = @import("std");
const wizdns = @import("wizdns");

const tls_context = wizdns.internals.transport.tls.context;
const compat_socket = wizdns.platform.compat.socket;
const compat_net = wizdns.platform.compat.net;
const compat_poll = wizdns.platform.compat.poll;
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;
const tmpdir = @import("../../../support/core/tmpdir.zig");

const default_cert_pem = @embedFile("../../../fixtures/tls/server.crt");
const default_key_pem = @embedFile("../../../fixtures/tls/server.key");

fn allocTlsFixturePaths(tmp: *tmpdir.Tmp) !struct {
    cert_path: []u8,
    key_path: []u8,
} {
    try tmpdir.writeFile(tmp.dir(), "server.crt", default_cert_pem);
    try tmpdir.writeFile(tmp.dir(), "server.key", default_key_pem);
    const cert_path = try tmp.pathAlloc(std.testing.allocator, "server.crt");
    errdefer std.testing.allocator.free(cert_path);
    return .{
        .cert_path = cert_path,
        .key_path = try tmp.pathAlloc(std.testing.allocator, "server.key"),
    };
}

const completeHandshake = @import("../../../support/tls/nonblocking_pair.zig").handshake;

fn readExactTls(session: *tls_context.TLSSession, buf: []u8) !void {
    const deadline = compat_net.makeDeadlineNs(1000);
    var off: usize = 0;
    while (off < buf.len) {
        const n = session.read(buf[off..]) catch |err| switch (err) {
            error.WouldBlockRead, error.WouldBlockWrite => {
                const interest: u32 = if (err == error.WouldBlockRead) @intCast(compat_poll.POLL.IN) else @intCast(compat_poll.POLL.OUT);
                try compat_net.waitSocketUntil(session.socket_fd, interest, deadline);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}

test "transport.tls.context: parseTlsVersionString handles supported and invalid inputs" {
    try std.testing.expectEqual(@as(?tls_context.TLSVersion, .tls_1_0), tls_context.parseTlsVersionString("1.0"));
    try std.testing.expectEqual(@as(?tls_context.TLSVersion, .tls_1_1), tls_context.parseTlsVersionString("1.1"));
    try std.testing.expectEqual(@as(?tls_context.TLSVersion, .tls_1_2), tls_context.parseTlsVersionString("1.2"));
    try std.testing.expectEqual(@as(?tls_context.TLSVersion, .tls_1_3), tls_context.parseTlsVersionString("1.3"));
    try std.testing.expectEqual(@as(?tls_context.TLSVersion, null), tls_context.parseTlsVersionString("2.0"));
}

test "transport.tls.context: client context supports ALPN and session creation" {
    const allocator = std.testing.allocator;

    var ctx = try tls_context.TLSContext.init(allocator, .{
        .alpn_protocols = &[_][]const u8{ "h2", "http/1.1" },
    }, false);
    defer ctx.deinit();

    try ctx.setSessionIdContext(&[_]u8{});

    const session = try ctx.createSession();
    defer wizdns.platform.bindings.ssl.SSL_free(session);
}

test "transport.tls.context: CA file and path release their sentinel allocations" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const paths = try allocTlsFixturePaths(&tmp);
    defer allocator.free(paths.cert_path);
    defer allocator.free(paths.key_path);
    const ca_path = try tmp.rootPathAlloc(allocator);
    defer allocator.free(ca_path);

    var ctx = try tls_context.TLSContext.init(allocator, .{
        .ca_file = paths.cert_path,
        .ca_path = ca_path,
    }, false);
    defer ctx.deinit();
}

test "transport.tls.context: CA path is processed without a CA file" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, tls_context.TLSContext.init(failing.allocator(), .{
        .ca_path = "ca-directory",
    }, false));
}

test "transport.tls.context: client certificate and key must be paired" {
    try std.testing.expectError(error.InvalidTLSCertificateConfig, tls_context.TLSContext.init(std.testing.allocator, .{
        .cert_file = "client.crt",
    }, false));
    try std.testing.expectError(error.InvalidTLSCertificateConfig, tls_context.TLSContext.init(std.testing.allocator, .{
        .key_file = "client.key",
    }, false));
}

test "transport.tls.context: ALPN encoding preserves preference order and one-byte lengths" {
    const allocator = std.testing.allocator;
    const longest: [255]u8 = @splat('x');
    const wire = try tls_context.encodeAlpn(allocator, &.{ "h2", &longest, "http/1.1" });
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(u8, "\x02h2\xff" ++ longest ++ "\x08http/1.1", wire);
    try std.testing.expectError(error.InvalidALPNProtocol, tls_context.encodeAlpn(allocator, &.{ "h2", "" }));
}

test "transport.tls.context: overly long ALPN entry is rejected" {
    const allocator = std.testing.allocator;
    const oversized = @as([256]u8, @splat('a'));

    try std.testing.expectError(error.ALPNProtocolTooLong, tls_context.TLSContext.init(allocator, .{
        .alpn_protocols = &[_][]const u8{oversized[0..]},
    }, false));
}

test "transport.tls.context: tls session ownership can be transferred with take" {
    const allocator = std.testing.allocator;
    const pair = try TcpPair.init();
    defer compat_socket.close(pair.local);
    defer compat_socket.close(pair.peer);

    var ctx = try tls_context.TLSContext.init(allocator, .{}, false);
    defer ctx.deinit();

    var session = try tls_context.TLSSession.init(&ctx, pair.local, null);
    var taken = session.take();
    defer taken.deinit();

    try std.testing.expect(session.ssl == null);
    try std.testing.expect(taken.ssl != null);
}

test "transport.tls.context: nonblocking handshake and io complete over fixture certificate" {
    const allocator = std.testing.allocator;
    const pair = try TcpPair.init();
    defer compat_socket.close(pair.local);
    defer compat_socket.close(pair.peer);

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const tls_paths = try allocTlsFixturePaths(&tmp);
    defer allocator.free(tls_paths.cert_path);
    defer allocator.free(tls_paths.key_path);

    var server_ctx = try tls_context.TLSContext.init(allocator, .{
        .cert_file = tls_paths.cert_path,
        .key_file = tls_paths.key_path,
        .insecure_skip_verify = true,
        .alpn_protocols = &.{"dot"},
    }, true);
    defer server_ctx.deinit();

    var client_ctx = try tls_context.TLSContext.init(allocator, .{
        .insecure_skip_verify = true,
        .cert_file = tls_paths.cert_path,
        .key_file = tls_paths.key_path,
        .alpn_protocols = &[_][]const u8{"dot"},
    }, false);
    defer client_ctx.deinit();

    var client = try tls_context.TLSSession.init(&client_ctx, pair.local, "localhost");
    defer client.deinit();
    var server = try tls_context.TLSSession.init(&server_ctx, pair.peer, null);
    defer server.deinit();

    const native = wizdns.platform.bindings.quic.c;
    try std.testing.expect(native.SSL_get0_chain(@ptrCast(client.ssl.?)) != null);
    try std.testing.expect(native.SSL_get0_chain(@ptrCast(server.ssl.?)) != null);
    const handshake = try completeHandshake(&client, &server);
    try std.testing.expect(native.SSL_get0_chain(@ptrCast(client.ssl.?)) == null);
    try std.testing.expect(native.SSL_get0_chain(@ptrCast(server.ssl.?)) == null);
    try std.testing.expect(handshake.client_blocked or handshake.server_blocked);
    try std.testing.expectEqualStrings("dot", client.getSelectedAlpn());
    try std.testing.expectEqualStrings("dot", server.getSelectedAlpn());

    try wizdns.internals.transport.io.stream.tlsWriteAll(&client, "ping", 1000);
    var inbound: [4]u8 = undefined;
    try readExactTls(&server, inbound[0..]);
    try std.testing.expectEqualStrings("ping", inbound[0..]);

    try wizdns.internals.transport.io.stream.tlsWriteAll(&server, "pong", 1000);
    var outbound: [4]u8 = undefined;
    try readExactTls(&client, outbound[0..]);
    try std.testing.expectEqualStrings("pong", outbound[0..]);

    client.shutdownGracefully() catch |err| switch (err) {
        error.WouldBlockRead, error.WouldBlockWrite => {},
        else => return err,
    };
}

test "transport.tls.context: BIO handshake write backpressure retains config through recovery and abort" {
    const a = std.testing.allocator;
    const native = wizdns.platform.bindings.quic.c;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const paths = try allocTlsFixturePaths(&tmp);
    defer a.free(paths.cert_path);
    defer a.free(paths.key_path);
    var server_ctx = try tls_context.TLSContext.init(a, .{ .cert_file = paths.cert_path, .key_file = paths.key_path }, true);
    defer server_ctx.deinit();
    var client_ctx = try tls_context.TLSContext.init(a, .{ .insecure_skip_verify = true }, false);
    defer client_ctx.deinit();
    for ([_]u16{ native.TLS1_2_VERSION, native.TLS1_3_VERSION }) |version| for ([_]bool{ false, true }) |abort_pending| {
        const client = try client_ctx.createSession();
        defer wizdns.platform.bindings.ssl.SSL_free(client);
        const server = try server_ctx.createSession();
        defer wizdns.platform.bindings.ssl.SSL_free(server);
        const c: *native.SSL = @ptrCast(client);
        const s: *native.SSL = @ptrCast(server);
        try std.testing.expectEqual(1, native.SSL_set_min_proto_version(c, version));
        try std.testing.expectEqual(1, native.SSL_set_max_proto_version(c, version));
        try std.testing.expectEqual(1, native.SSL_set_min_proto_version(s, version));
        try std.testing.expectEqual(1, native.SSL_set_max_proto_version(s, version));
        var cb: ?*native.BIO = null;
        var sb: ?*native.BIO = null;
        try std.testing.expectEqual(1, native.BIO_new_bio_pair(&cb, 1024, &sb, 1024));
        native.SSL_set_bio(c, cb, cb);
        native.SSL_set_bio(s, sb, sb);
        const deadline = wizdns.platform.compat.time.monotonicNs() + 3 * std.time.ns_per_s;
        while (true) {
            if (wizdns.platform.compat.time.monotonicNs() >= deadline) return error.HandshakeTimeout;
            _ = try bioHandshakeStep(c);
            if (try bioHandshakeStep(s) == native.SSL_ERROR_WANT_WRITE) break;
        }
        try std.testing.expectEqual(@as(usize, 0), native.BIO_ctrl_get_write_guarantee(sb));
        const pending = native.BIO_ctrl_pending(cb);
        try std.testing.expect(pending > 0);
        try std.testing.expect(native.SSL_get0_chain(s) != null);
        try std.testing.expectEqual(native.SSL_ERROR_WANT_WRITE, try bioHandshakeStep(s));
        try std.testing.expectEqual(pending, native.BIO_ctrl_pending(cb));
        _ = try bioHandshakeStep(c);
        try std.testing.expect(native.SSL_get0_chain(s) != null);
        if (abort_pending) continue;
        var client_done = false;
        var server_done = false;
        while (!client_done or !server_done) {
            if (wizdns.platform.compat.time.monotonicNs() >= deadline) return error.HandshakeTimeout;
            if (!client_done) client_done = try bioHandshakeStep(c) == native.SSL_ERROR_NONE else {
                var byte: [1]u8 = undefined;
                const result = native.SSL_read(c, &byte, byte.len);
                try std.testing.expect(result <= 0);
                const err = native.SSL_get_error(c, result);
                try std.testing.expect(err == native.SSL_ERROR_WANT_READ or err == native.SSL_ERROR_WANT_WRITE);
            }
            if (!server_done) server_done = try bioHandshakeStep(s) == native.SSL_ERROR_NONE;
        }
        try std.testing.expect(native.SSL_get0_chain(s) == null);
        var written = false;
        var out: [4]u8 = undefined;
        while (true) {
            if (wizdns.platform.compat.time.monotonicNs() >= deadline) return error.HandshakeTimeout;
            if (!written) {
                const result = native.SSL_write(s, "ping", 4);
                if (result > 0) {
                    try std.testing.expectEqual(4, result);
                    written = true;
                } else {
                    const err = native.SSL_get_error(s, result);
                    try std.testing.expect(err == native.SSL_ERROR_WANT_READ or err == native.SSL_ERROR_WANT_WRITE);
                }
            }
            const result = native.SSL_read(c, &out, out.len);
            if (result > 0) {
                try std.testing.expectEqual(4, result);
                try std.testing.expectEqualStrings("ping", &out);
                break;
            }
            const err = native.SSL_get_error(c, result);
            try std.testing.expect(err == native.SSL_ERROR_WANT_READ or err == native.SSL_ERROR_WANT_WRITE);
        }
    };
}

fn bioHandshakeStep(session: *wizdns.platform.bindings.quic.c.SSL) !c_int {
    const native = wizdns.platform.bindings.quic.c;
    const result = native.SSL_do_handshake(session);
    if (result == 1) return native.SSL_ERROR_NONE;
    const err = native.SSL_get_error(session, result);
    try std.testing.expect(err == native.SSL_ERROR_WANT_READ or err == native.SSL_ERROR_WANT_WRITE);
    return err;
}

test "transport.tls.context: verified client handshake failure still returns SSLConnectFailed" {
    const allocator = std.testing.allocator;
    const pair = try TcpPair.init();
    defer compat_socket.close(pair.local);
    defer compat_socket.close(pair.peer);

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const tls_paths = try allocTlsFixturePaths(&tmp);
    defer allocator.free(tls_paths.cert_path);
    defer allocator.free(tls_paths.key_path);

    var server_ctx = try tls_context.TLSContext.init(allocator, .{
        .cert_file = tls_paths.cert_path,
        .key_file = tls_paths.key_path,
    }, true);
    defer server_ctx.deinit();

    var client_ctx = try tls_context.TLSContext.init(allocator, .{
        .alpn_protocols = &[_][]const u8{"http/1.1"},
    }, false);
    defer client_ctx.deinit();

    var client = try tls_context.TLSSession.init(&client_ctx, pair.local, "localhost");
    defer client.deinit();
    var server = try tls_context.TLSSession.init(&server_ctx, pair.peer, null);
    defer server.deinit();

    try std.testing.expectError(error.SSLConnectFailed, completeHandshake(&client, &server));
}

test "transport.tls.context: trusted certificate must match DNS or IP identity" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "identity.crt", @embedFile("../../../fixtures/tls/server.crt"));
    try tmpdir.writeFile(tmp.dir(), "identity.key", @embedFile("../../../fixtures/tls/server.key"));
    const cert = try tmp.pathAlloc(allocator, "identity.crt");
    defer allocator.free(cert);
    const key = try tmp.pathAlloc(allocator, "identity.key");
    defer allocator.free(key);
    var server_ctx = try tls_context.TLSContext.init(allocator, .{
        .cert_file = cert,
        .key_file = key,
        .insecure_skip_verify = true,
    }, true);
    defer server_ctx.deinit();
    const trust: tls_context.TLSConfig = .{ .ca_file = cert };
    const store = (try trust.acquireTrustStore(allocator)).?;
    defer wizdns.platform.bindings.ssl.X509_STORE_free(store);
    for ([_]struct { name: []const u8, insecure: bool = false, matches: bool = true }{
        .{ .name = "identity.test" },
        .{ .name = "127.0.0.1" },
        .{ .name = "::1" },
        .{ .name = "wrong.test", .matches = false },
        .{ .name = "127.0.0.2", .matches = false },
        .{ .name = "::2", .matches = false },
        .{ .name = "wrong.test", .insecure = true },
    }) |case| {
        const pair = try TcpPair.init();
        defer compat_socket.close(pair.local);
        defer compat_socket.close(pair.peer);
        var client_ctx = try tls_context.TLSContext.init(allocator, .{
            .trust_store = store,
            .insecure_skip_verify = case.insecure,
        }, false);
        defer client_ctx.deinit();
        var client = try tls_context.TLSSession.init(&client_ctx, pair.local, case.name);
        defer client.deinit();
        var server = try tls_context.TLSSession.init(&server_ctx, pair.peer, null);
        defer server.deinit();
        if (case.matches) {
            _ = try completeHandshake(&client, &server);
        } else {
            try std.testing.expectError(error.SSLConnectFailed, completeHandshake(&client, &server));
        }
    }
}

fn initAlpnContext(allocator: std.mem.Allocator, is_server: bool) !void {
    var ctx = try tls_context.TLSContext.init(allocator, .{
        .insecure_skip_verify = true,
        .alpn_protocols = &.{ "h2", "http/1.1" },
    }, is_server);
    defer ctx.deinit();
}

test "transport.tls.context: ALPN initialization rolls back allocation failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initAlpnContext, .{false});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initAlpnContext, .{true});
}

test "transport.tls.context: server retains no TLS12 session history when clients decline tickets" {
    const ssl = wizdns.platform.bindings.ssl;
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const paths = try allocTlsFixturePaths(&tmp);
    defer a.free(paths.cert_path);
    defer a.free(paths.key_path);
    var server_ctx = try tls_context.TLSContext.init(a, .{
        .cert_file = paths.cert_path,
        .key_file = paths.key_path,
    }, true);
    defer server_ctx.deinit();
    var client_ctx = try tls_context.TLSContext.init(a, .{ .insecure_skip_verify = true }, false);
    defer client_ctx.deinit();
    try std.testing.expectEqual(1, ssl.SSL_CTX_set_max_proto_version(server_ctx.ctx, ssl.TLS1_2_VERSION));
    try std.testing.expectEqual(1, ssl.SSL_CTX_set_max_proto_version(client_ctx.ctx, ssl.TLS1_2_VERSION));
    _ = ssl.SSL_CTX_set_options(client_ctx.ctx, ssl.SSL_OP_NO_TICKET);
    for (0..32) |_| {
        const pair = try TcpPair.init();
        defer pair.deinit();
        var client = try tls_context.TLSSession.init(&client_ctx, pair.local, null);
        defer client.deinit();
        var server = try tls_context.TLSSession.init(&server_ctx, pair.peer, null);
        defer server.deinit();
        _ = try completeHandshake(&client, &server);
        try std.testing.expectEqual(0, ssl.SSL_session_reused(client.ssl));
    }
    try std.testing.expectEqual(@as(usize, 0), ssl.SSL_CTX_sess_number(server_ctx.ctx));
}

test "transport.tls.context: stateless TLS12 and TLS13 tickets resume without server session history" {
    const ssl = wizdns.platform.bindings.ssl;
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const paths = try allocTlsFixturePaths(&tmp);
    defer a.free(paths.cert_path);
    defer a.free(paths.key_path);
    for ([_]tls_context.TLSVersion{ .tls_1_2, .tls_1_3 }) |version| {
        var server_ctx = try tls_context.TLSContext.init(a, .{
            .cert_file = paths.cert_path,
            .key_file = paths.key_path,
            .min_version = version,
        }, true);
        defer server_ctx.deinit();
        var client_ctx = try tls_context.TLSContext.init(a, .{ .insecure_skip_verify = true, .min_version = version }, false);
        defer client_ctx.deinit();
        try std.testing.expectEqual(1, ssl.SSL_CTX_set_max_proto_version(server_ctx.ctx, version.toBoringSSL()));
        try std.testing.expectEqual(1, ssl.SSL_CTX_set_max_proto_version(client_ctx.ctx, version.toBoringSSL()));
        var cache: tls_context.ClientSessionCache = .{};
        defer cache.deinit();
        cache.attach(client_ctx.ctx);
        defer tls_context.ClientSessionCache.detach(client_ctx.ctx);
        for (0..3) |iteration| {
            const pair = try TcpPair.init();
            defer pair.deinit();
            var client = try tls_context.TLSSession.init(&client_ctx, pair.local, null);
            defer client.deinit();
            var server = try tls_context.TLSSession.init(&server_ctx, pair.peer, null);
            defer server.deinit();
            if (iteration != 0) cache.applyTo(client.ssl.?);
            _ = try completeHandshake(&client, &server);
            try std.testing.expectEqual(@as(c_int, if (iteration == 0) 0 else 1), ssl.SSL_session_reused(client.ssl));
            try std.testing.expectEqual(@as(c_int, if (iteration == 0) 0 else 1), ssl.SSL_session_reused(server.ssl));
            try wizdns.internals.transport.io.stream.tlsWriteAll(&server, "ticket", 1000);
            var bytes: [6]u8 = undefined;
            try readExactTls(&client, &bytes);
            try std.testing.expectEqualStrings("ticket", &bytes);
            const session = cache.acquire() orelse return error.TestExpectedSessionTicket;
            ssl.SSL_SESSION_free(session);
            try std.testing.expectEqual(@as(usize, 0), ssl.SSL_CTX_sess_number(server_ctx.ctx));
        }
    }
}
