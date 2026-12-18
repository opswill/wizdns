// DoH unified stream poller in-thread routing, ownership, and topology regression tests.

const std = @import("std");
const wizdns = @import("wizdns");
const doh = wizdns.internals.ingress.doh;
const tls = wizdns.internals.transport.tls.context;
const compat = wizdns.platform.compat;
const tmpdir = @import("../../support/core/tmpdir.zig");
const TcpPair = @import("../../support/core/tcp_pair.zig").TcpPair;

fn exerciseInThreadRouting(alpn: []const u8, enable_target: bool) !void {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "server.crt", @embedFile("../../fixtures/tls/server.crt"));
    try tmpdir.writeFile(tmp.dir(), "server.key", @embedFile("../../fixtures/tls/server.key"));
    const cert = try tmp.pathAlloc(allocator, "server.crt");
    defer allocator.free(cert);
    const key = try tmp.pathAlloc(allocator, "server.key");
    defer allocator.free(key);

    var stream_protocols: [2][]const u8 = undefined;
    var server_ctx = try tls.TLSContext.init(allocator, .{
        .cert_file = cert,
        .key_file = key,
        .alpn_protocols = doh.stream_router.streamAlpn(&.{ "h3", "h2", "http/1.1" }, &stream_protocols),
    }, true);
    defer server_ctx.deinit();

    var client_ctx = try tls.TLSContext.init(allocator, .{
        .insecure_skip_verify = true,
        .alpn_protocols = &.{ "h3", alpn },
    }, false);
    defer client_ctx.deinit();

    const is_h2 = std.mem.eql(u8, alpn, "h2");
    const http = wizdns.wire.alpn.DohVersions{
        .http1 = if (enable_target) !is_h2 else is_h2,
        .http2 = if (enable_target) is_h2 else !is_h2,
    };

    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    var runtime = try wizdns.runtime.listener.stream_runtime.Runtime.init(allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    runtime.configureAdmissionBudget(&capacity, 8);

    var h2_streams: ?doh.h2_stream_storage.Storage = if (http.http2) try doh.h2_stream_storage.Storage.init(allocator, 8) else null;
    defer if (h2_streams) |*s| s.deinit();

    var pool: doh.stream_runtime.StreamPool = undefined;
    var dispatcher: wizdns.query.Dispatcher = undefined;
    try pool.init(
        allocator,
        &runtime,
        1,
        http,
        &dispatcher,
        "stream-test",
        &server_ctx,
        4,
        if (h2_streams != null) &h2_streams.? else null,
    );
    var stopped = false;
    defer if (!stopped) pool.stop();

    const pair = try TcpPair.init();
    defer compat.socket.close(pair.local);
    var submitted = false;
    defer if (!submitted) compat.socket.close(pair.peer);
    var client = try tls.TLSSession.init(&client_ctx, pair.local, "localhost");
    defer client.deinit();

    try runtime.tryAdmitAcceptedConnection();
    try pool.submit(.{
        .sock = pair.peer,
        .peer_addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0),
        .accepted_at_ns = compat.time.monotonicNs(),
        .admission = runtime.connections,
    });
    submitted = true;

    try wizdns.internals.transport.io.stream.tlsHandshakeClient(&client, 2000);
    try std.testing.expectEqualStrings(alpn, client.getSelectedAlpn());

    if (!enable_target) {
        // Unsupported ALPN target must close the peer socket promptly.
        var buf: [256]u8 = undefined;
        const deadline = compat.net.makeDeadlineNs(2000);
        while (true) {
            try compat.net.waitSocketUntil(pair.local, @intCast(compat.poll.POLL.IN), deadline);
            const n = compat.net.recv(pair.local, &buf, 0) catch |err| switch (err) {
                error.WouldBlock, error.Interrupted => continue,
                error.ConnectionReset => break,
                else => return err,
            };
            if (n == 0) break;
        }
    }

    pool.stop();
    stopped = true;
    try std.testing.expectEqual(@as(usize, 0), runtime.connections.active.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), pool.pollers.len);
}

test "ingress.doh.stream.runtime: in-thread routing adopts h2 and http1 without extra threads" {
    for ([_][]const u8{ "h2", "http/1.1" }) |alpn| try exerciseInThreadRouting(alpn, true);
}

test "ingress.doh.stream.runtime: disabled protocol target closes connection and releases admission" {
    for ([_][]const u8{ "h2", "http/1.1" }) |alpn| try exerciseInThreadRouting(alpn, false);
}

test "ingress.doh.listener: unified stream topology uses exactly worker_count pollers" {
    const t1 = doh.listener.streamTopology(1, .{ .http1 = true, .http2 = true });
    try std.testing.expectEqual(@as(usize, 1), t1.pollers);
    try std.testing.expect(t1.http1);
    try std.testing.expect(t1.http2);
    try std.testing.expectEqual(@as(usize, 1), t1.total_pollers);

    const t4_both = doh.listener.streamTopology(wizdns.runtime.limits.DEFAULT_DOH_STREAM_WORKER_COUNT, .{ .http1 = true, .http2 = true });
    try std.testing.expectEqual(@as(usize, 4), t4_both.pollers);
    try std.testing.expect(t4_both.http1);
    try std.testing.expect(t4_both.http2);
    try std.testing.expectEqual(@as(usize, 4), t4_both.total_pollers);

    const t4_h1 = doh.listener.streamTopology(4, .{ .http1 = true, .http2 = false });
    try std.testing.expectEqual(@as(usize, 4), t4_h1.pollers);
    try std.testing.expect(t4_h1.http1);
    try std.testing.expect(!t4_h1.http2);
    try std.testing.expectEqual(@as(usize, 4), t4_h1.total_pollers);

    const t4_h2 = doh.listener.streamTopology(4, .{ .http1 = false, .http2 = true });
    try std.testing.expectEqual(@as(usize, 4), t4_h2.pollers);
    try std.testing.expect(!t4_h2.http1);
    try std.testing.expect(t4_h2.http2);
    try std.testing.expectEqual(@as(usize, 4), t4_h2.total_pollers);

    const t8 = doh.listener.streamTopology(8, .{ .http1 = true, .http2 = true });
    try std.testing.expectEqual(@as(usize, 8), t8.pollers);
    try std.testing.expectEqual(@as(usize, 8), t8.total_pollers);
}
