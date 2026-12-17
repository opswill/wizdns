// DoH TLS router handoff ownership and poll registration regression tests.

const std = @import("std");
const wizdns = @import("wizdns");
const doh = wizdns.internals.ingress.doh;
const tls = wizdns.internals.transport.tls.context;
const compat = wizdns.platform.compat;
const tmpdir = @import("../../support/core/tmpdir.zig");
const TcpPair = @import("../../support/core/tcp_pair.zig").TcpPair;

const Probe = struct {
    pool: *doh.stream_runtime.RouterPool,
    reject: bool,
    detached: bool = false,
    empty_buffer: bool = false,
    done: std.Io.Event = .unset,

    fn submit(ctx: *anyopaque, job: doh.stream_handoff.ConnectionJob) anyerror!void {
        const self: *Probe = @ptrCast(@alignCast(ctx));
        // This callback runs on the router owner, before the target can close or reuse the fd.
        const poller = &self.pool.pollers[0];
        self.detached = poller.event_backend.loop.watch_count == 0;
        var current = poller.all_conns.head;
        while (current) |conn| : (current = conn.all_link.next) {
            if (conn.slot_index != null) self.detached = false;
        }
        self.empty_buffer = job.conn_buf.capacity == 0;
        if (!self.reject) doh.stream_handoff.cleanupConnectionJob(job, false);
        self.done.set(std.testing.io);
        if (self.reject) return error.QueueFull;
    }
};

fn exerciseHandoff(alpn: []const u8, reject: bool) !void {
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
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    var runtime = try wizdns.runtime.listener.stream_runtime.Runtime.init(allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    runtime.configureAdmissionBudget(&capacity, 4);
    var pool: doh.stream_runtime.RouterPool = undefined;
    var probe = Probe{ .pool = &pool, .reject = reject };
    var target = doh.stream_handoff.Target{ .context = &probe, .submit_fn = Probe.submit };
    var dispatcher: wizdns.query.Dispatcher = undefined;
    try pool.init(allocator, &runtime, 1, &dispatcher, "router-test", &server_ctx, &target, &target);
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
    try probe.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    pool.stop();
    stopped = true;
    try std.testing.expectEqual(@as(usize, 0), runtime.connections.active.load(.acquire));
    try std.testing.expect(probe.detached);
    try std.testing.expect(probe.empty_buffer);
    try std.testing.expectEqual(@as(usize, 0), pool.pollers.len);
    try std.testing.expectEqualStrings(alpn, client.getSelectedAlpn());

    // Both an accepting target and a rejecting target must eventually close the peer fd.
    var buf: [1024]u8 = undefined;
    const deadline = compat.net.makeDeadlineNs(2000);
    while (true) {
        try compat.net.waitSocketUntil(pair.local, @intCast(compat.poll.POLL.IN), deadline);
        const n = compat.net.recv(pair.local, &buf, 0) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            error.ConnectionReset => return,
            else => return err,
        };
        if (n == 0) return;
    }
}

test "ingress.doh.stream.runtime: handoff detaches the socket before transferring ownership" {
    for ([_][]const u8{ "h2", "http/1.1" }) |alpn| try exerciseHandoff(alpn, false);
}

test "ingress.doh.stream.runtime: rejected handoff closes the transferred socket and drains on stop" {
    for ([_][]const u8{ "h2", "http/1.1" }) |alpn| try exerciseHandoff(alpn, true);
}

test "ingress DoH handoff: rejected receiver drains TLS sockets and buffers without allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var context = try tls.TLSContext.init(allocator, .{ .insecure_skip_verify = true }, false);
    defer context.deinit();
    var jobs = try wizdns.runtime.queue.ResultQueue(doh.stream_handoff.ConnectionJob).init(allocator, 20);
    defer jobs.deinit();
    defer doh.stream_handoff.drainConnectionQueue(&jobs);
    var dispatcher: wizdns.query.Dispatcher = undefined;
    var sockets: [20]compat.socket.socket_t = undefined;
    for (&sockets) |*fd| {
        fd.* = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.STREAM, compat.socket.IPPROTO.TCP);
        errdefer compat.socket.close(fd.*);
        var session = try tls.TLSSession.init(&context, fd.*, null);
        errdefer session.deinit();
        var buffer = try std.ArrayList(u8).initCapacity(allocator, 128);
        errdefer buffer.deinit(allocator);
        try buffer.appendSlice(allocator, "unconsumed HTTP data");
        try std.testing.expectEqual(.queued, jobs.push(.{
            .allocator = allocator,
            .tls_session = session,
            .dispatcher = &dispatcher,
            .listener_name = "retired-receiver",
            .peer_addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1),
            .conn_buf = buffer,
        }));
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    doh.stream_handoff.drainConnectionQueue(&jobs);
    try std.testing.expectEqual(@as(usize, 0), jobs.len());
    for (sockets) |fd| {
        if (compat.socket.setNonBlocking(fd, true)) |_| return error.SocketStillOpen else |_| {}
    }
    try std.testing.expect(!failing.has_induced_failure);
}

test "ingress.doh.listener: router pollers cap at 2 while protocol pollers follow worker_count" {
    const t1 = doh.listener.streamTopology(1, .{ .http1 = true, .http2 = true });
    try std.testing.expectEqual(@as(usize, 1), t1.router_pollers);
    try std.testing.expectEqual(@as(usize, 1), t1.h1_pollers);
    try std.testing.expectEqual(@as(usize, 1), t1.h2_pollers);
    try std.testing.expectEqual(@as(usize, 3), t1.total_pollers);

    const t2 = doh.listener.streamTopology(2, .{ .http1 = true, .http2 = true });
    try std.testing.expectEqual(@as(usize, 2), t2.router_pollers);
    try std.testing.expectEqual(@as(usize, 2), t2.h1_pollers);
    try std.testing.expectEqual(@as(usize, 2), t2.h2_pollers);
    try std.testing.expectEqual(@as(usize, 6), t2.total_pollers);

    const t4_both = doh.listener.streamTopology(wizdns.runtime.limits.DEFAULT_DOH_STREAM_WORKER_COUNT, .{ .http1 = true, .http2 = true });
    try std.testing.expectEqual(@as(usize, 2), t4_both.router_pollers);
    try std.testing.expectEqual(@as(usize, 4), t4_both.h1_pollers);
    try std.testing.expectEqual(@as(usize, 4), t4_both.h2_pollers);
    try std.testing.expectEqual(@as(usize, 10), t4_both.total_pollers);

    const t4_h1 = doh.listener.streamTopology(4, .{ .http1 = true, .http2 = false });
    try std.testing.expectEqual(@as(usize, 2), t4_h1.router_pollers);
    try std.testing.expectEqual(@as(usize, 4), t4_h1.h1_pollers);
    try std.testing.expectEqual(@as(usize, 0), t4_h1.h2_pollers);
    try std.testing.expectEqual(@as(usize, 6), t4_h1.total_pollers);

    const t4_h2 = doh.listener.streamTopology(4, .{ .http1 = false, .http2 = true });
    try std.testing.expectEqual(@as(usize, 2), t4_h2.router_pollers);
    try std.testing.expectEqual(@as(usize, 0), t4_h2.h1_pollers);
    try std.testing.expectEqual(@as(usize, 4), t4_h2.h2_pollers);
    try std.testing.expectEqual(@as(usize, 6), t4_h2.total_pollers);

    const t8 = doh.listener.streamTopology(8, .{ .http1 = true, .http2 = true });
    try std.testing.expectEqual(@as(usize, 2), t8.router_pollers);
    try std.testing.expectEqual(@as(usize, 8), t8.h1_pollers);
    try std.testing.expectEqual(@as(usize, 8), t8.h2_pollers);
    try std.testing.expectEqual(@as(usize, 18), t8.total_pollers);
}
