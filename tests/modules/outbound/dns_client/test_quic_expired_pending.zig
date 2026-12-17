// QUIC pending expiry, cancellation and idle connection lifecycle regressions.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const socket = wizdns.platform.compat.socket;
const address = wizdns.platform.compat.dns_resolve;
const time = wizdns.platform.compat.time;

test "outbound H3 and DoQ: expired pending query sends no QUIC Initial" {
    const allocator = std.testing.allocator;
    var local = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    const receiver = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(receiver);
    try socket.bind(receiver, local.sockaddrConst(), local.getOsSockLen());
    try socket.getsockname(receiver, local.sockaddrMut(), &local.len);
    inline for (.{ clients.doh3_driver.Doh3AsyncDriver, clients.doq_driver.DoqAsyncDriver }) |Driver| {
        const driver = try Driver.init(std.testing.io, allocator, .{
            .protocol = if (Driver == clients.doh3_driver.Doh3AsyncDriver) .doh3 else .doq,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = local.getPort(),
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        const now = time.monotonicNs();
        try driver.asDriver().submit(.{
            .token = 1,
            .request_id = @splat('T'),
            .dns_query = &.{ 0x12, 0x34 },
            .deadline_ns = now -| 1,
        }, allocator);
        var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try driver.asDriver().onTimeout(now, allocator, &out);
        try std.testing.expectEqual(@as(usize, 1), out.items.len);
        try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
        var packet: [2048]u8 = undefined;
        try std.testing.expectError(error.WouldBlock, wizdns.platform.compat.net.recv(receiver, &packet, 0));
        try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
        try std.testing.expectEqual(@as(usize, 0), driver.client.pending_streams.len);
        try std.testing.expectEqual(@as(usize, 0), driver.client.readyCount());
        try std.testing.expect(driver.asDriver().pollFd() == null);
        // The abandoned handshake is already closed; later timers stay idle.
        driver.client.last_used_ns = 0;
        try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
        try std.testing.expect(driver.client.conn == null);
        out.clearRetainingCapacity();
        try driver.asDriver().onTimeout(now, allocator, &out);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try std.testing.expect(driver.client.conn == null);
    }
}

test "outbound H3 and DoQ: idle client drive does not recreate connection" {
    inline for (.{ clients.doh3_client.Doh3Client, clients.doq_client.DoqClient }) |Client| {
        var client = try Client.init(std.testing.io, std.testing.allocator, .{
            .protocol = if (Client == clients.doh3_client.Doh3Client) .doh3 else .doq,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer client.deinit();
        try client.drive(time.monotonicNs(), false, false);
        try std.testing.expect(client.conn == null);
    }
}

test "outbound H3 and DoQ: cancel pending middle while handshake is blocked" {
    const allocator = std.testing.allocator;
    var local = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    const receiver = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(receiver);
    try socket.bind(receiver, local.sockaddrConst(), local.getOsSockLen());
    try socket.getsockname(receiver, local.sockaddrMut(), &local.len);
    inline for (.{ clients.doh3_driver.Doh3AsyncDriver, clients.doq_driver.DoqAsyncDriver }) |Driver| {
        const driver = try Driver.init(std.testing.io, allocator, .{
            .protocol = if (Driver == clients.doh3_driver.Doh3AsyncDriver) .doh3 else .doq,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = local.getPort(),
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        const now = time.monotonicNs();
        for (1..4) |token| {
            try driver.asDriver().submit(.{
                .token = token,
                .request_id = @splat('T'),
                .dns_query = &.{ 0x12, 0x34 },
                .deadline_ns = now + std.time.ns_per_s,
            }, allocator);
        }
        driver.asDriver().cancel(2);
        var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
        driver.client.allocator = failing.allocator();
        defer driver.client.allocator = allocator;
        try driver.asDriver().onEvent(now, .{}, allocator, &out);
        try std.testing.expectEqual(@as(usize, 1), out.items.len);
        try std.testing.expectEqual(@as(usize, 2), out.items[0].token);
        try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
        try std.testing.expectEqual(@as(usize, 2), driver.requests.count);
        try std.testing.expectEqual(@as(usize, 2), driver.client.pending_streams.len);
        try std.testing.expectEqual(@as(usize, 1), driver.client.pending_streams.head.?.token);
        try std.testing.expectEqual(@as(usize, 3), driver.client.pending_streams.tail.?.token);
    }
}

test "outbound H3 and DoQ: pending query prevents idle connection replacement" {
    inline for (.{ clients.doh3_client.Doh3Client, clients.doq_client.DoqClient }) |Client| {
        var client = try Client.init(std.testing.io, std.testing.allocator, .{
            .protocol = if (Client == clients.doh3_client.Doh3Client) .doh3 else .doq,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer client.deinit();
        _ = try client.submitAsync(&.{ 0x12, 0x34 }, std.math.maxInt(u64));
        client.last_used_ns = 0;
        _ = try client.submitAsync(&.{ 0x56, 0x78 }, std.math.maxInt(u64));
        try std.testing.expectEqual(@as(u64, 0), client.last_used_ns);
        try std.testing.expect(!client.idleExpiredForMetrics());
        // The same protection applies after admission to an active stream.
        while (client.pending_streams.pop()) |ctx| client.active_streams.push(ctx);
        try std.testing.expect(!client.idleExpiredForMetrics());
        const active = client.active_streams;
        client.active_streams = .{};
        defer client.active_streams = active;
        try std.testing.expect(client.idleExpiredForMetrics());
    }
}

test "outbound H3 and DoQ: snapshots retain expired connection until owner dispatch" {
    const allocator = std.testing.allocator;
    var local = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    const receiver = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(receiver);
    try socket.bind(receiver, local.sockaddrConst(), local.getOsSockLen());
    try socket.getsockname(receiver, local.sockaddrMut(), &local.len);
    inline for (.{ clients.doh3_driver.Doh3AsyncDriver, clients.doq_driver.DoqAsyncDriver }) |Driver| {
        for ([_]bool{ false, true }) |via_timeout| {
            const driver = try Driver.init(std.testing.io, allocator, .{
                .protocol = if (Driver == clients.doh3_driver.Doh3AsyncDriver) .doh3 else .doq,
                .request_capacity = 8,
                .address = "127.0.0.1",
                .port = local.getPort(),
                .tls_config = .{ .insecure_skip_verify = true },
            });
            defer driver.asDriver().deinit();
            const Connection = @typeInfo(@TypeOf(driver.client.conn.?)).pointer.child;
            const conn = try Connection.init(&driver.client, allocator, driver.client.ssl_ctx, local, driver.client.config.tls_config, null, null, driver.client.config.timeout_ms);
            driver.client.conn = conn;
            driver.client.last_used_ns = 0;
            @memcpy(conn.pending_packet.bytes[0..4], "held");
            conn.pending_packet.len = 4;
            for (0..2) |_| {
                try std.testing.expectEqual(@as(u64, 0), driver.asDriver().nextDeadlineNs().?);
                const watch = driver.asDriver().pollFd() orelse return error.MissingWatch;
                try std.testing.expectEqual(conn.socket, watch.fd);
                try std.testing.expect(watch.interest.read and watch.interest.write);
                try std.testing.expectEqual(conn, driver.client.conn.?);
                try std.testing.expectEqualStrings("held", conn.pending_packet.bytes[0..conn.pending_packet.len]);
            }
            var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
            defer out.deinit(allocator);
            if (via_timeout) {
                try driver.asDriver().onTimeout(time.monotonicNs(), allocator, &out);
            } else {
                try driver.asDriver().onEvent(time.monotonicNs(), .{ .readable = true, .writable = true }, allocator, &out);
            }
            try std.testing.expect(driver.client.conn == null);
            try std.testing.expect(driver.asDriver().pollFd() == null);
            try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
            try std.testing.expectEqual(@as(usize, 0), out.items.len);
            var packet: [32]u8 = undefined;
            try std.testing.expectError(error.WouldBlock, wizdns.platform.compat.net.recv(receiver, &packet, 0));
        }
    }
}

test "outbound H3 and DoQ: due QUIC timer sends probes despite read-only stale readiness" {
    const allocator = std.testing.allocator;
    const compat = wizdns.platform.compat;
    inline for (.{ clients.doh3_driver.Doh3AsyncDriver, clients.doq_driver.DoqAsyncDriver }) |Driver| {
        var local = address.initIp4(.{ 127, 0, 0, 1 }, 0);
        const receiver = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
        defer socket.close(receiver);
        try socket.bind(receiver, local.sockaddrConst(), local.getOsSockLen());
        try socket.getsockname(receiver, local.sockaddrMut(), &local.len);
        const driver = try Driver.init(std.testing.io, allocator, .{
            .protocol = if (Driver == clients.doh3_driver.Doh3AsyncDriver) .doh3 else .doq,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = local.getPort(),
            .timeout_ms = 10000,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        const deadline = time.monotonicNs() + 5 * std.time.ns_per_s;
        try driver.asDriver().submit(.{
            .token = 1,
            .request_id = @splat('T'),
            .dns_query = &.{ 0x12, 0x34 },
            .deadline_ns = deadline + 5 * std.time.ns_per_s,
        }, allocator);
        var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try driver.asDriver().onEvent(time.monotonicNs(), .{}, allocator, &out);
        try compat.net.waitReadable(receiver, 1000);
        var packet: [2048]u8 = undefined;
        var initial_packets: usize = 0;
        while (true) {
            const n = compat.net.recv(receiver, &packet, 0) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            try std.testing.expect(n > 0);
            initial_packets += 1;
        }
        try std.testing.expect(initial_packets > 0);
        while (true) {
            const now = time.monotonicNs();
            if (now >= deadline) return error.ProbeNotSent;
            const due = driver.asDriver().nextDeadlineNs() orelse return error.MissingQuicTimer;
            const wait_ns = @min(due -| now, deadline - now);
            const wait_ms: i32 = @intCast(@divCeil(@as(u64, wait_ns), std.time.ns_per_ms));
            var fds = [_]compat.poll.pollfd{.{ .fd = receiver, .events = @intCast(compat.poll.POLL.IN), .revents = 0 }};
            _ = try compat.poll.poll(&fds, wait_ms);
            // No server response exists; the reported read event must not hide timer output.
            try driver.asDriver().onEvent(time.monotonicNs(), .{ .readable = true, .writable = false }, allocator, &out);
            const n = compat.net.recv(receiver, &packet, 0) catch |err| switch (err) {
                error.WouldBlock => continue,
                else => return err,
            };
            try std.testing.expect(n > 0);
            break;
        }
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        driver.asDriver().cancel(1);
        try driver.asDriver().onEvent(time.monotonicNs(), .{}, allocator, &out);
    }
}

test "outbound H3 and DoQ: stalled SOCKS5 setup observes both handshake and association deadlines" {
    const allocator = std.testing.allocator;
    inline for (.{ clients.doh3_driver.Doh3AsyncDriver, clients.doq_driver.DoqAsyncDriver }) |Driver| {
        for ([_]bool{ false, true }) |association_expires| {
            var proxy_addr = address.initIp4(.{ 127, 0, 0, 1 }, 0);
            const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
            defer socket.close(listener);
            try socket.bind(listener, proxy_addr.sockaddrConst(), proxy_addr.getOsSockLen());
            try socket.listen(listener, 1);
            try socket.getsockname(listener, proxy_addr.sockaddrMut(), &proxy_addr.len);
            const driver = try Driver.init(std.testing.io, allocator, .{
                .protocol = if (Driver == clients.doh3_driver.Doh3AsyncDriver) .doh3 else .doq,
                .request_capacity = 8,
                .address = "127.0.0.1",
                .port = 853,
                .timeout_ms = 10000,
                .proxy = .{ .address = "127.0.0.1", .port = proxy_addr.getPort() },
                .tls_config = .{ .insecure_skip_verify = true },
            });
            defer driver.asDriver().deinit();
            try driver.asDriver().submit(.{
                .token = 1,
                .request_id = @splat('T'),
                .dns_query = &.{ 0x12, 0x34 },
                .deadline_ns = time.monotonicNs() + 10 * std.time.ns_per_s,
            }, allocator);
            try wizdns.platform.compat.net.waitReadable(listener, 5000);
            const peer = try socket.accept(listener, null, null);
            defer socket.close(peer);
            var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
            defer out.deinit(allocator);
            try driver.asDriver().onEvent(time.monotonicNs(), .{ .readable = false, .writable = true }, allocator, &out);
            const conn = driver.client.conn.?;
            const assoc = &conn.proxy_assoc.?;
            try std.testing.expect(assoc.setup != null);
            conn.io_turn.read_pending = true;
            conn.io_turn.send_pending = true;
            try std.testing.expect(!driver.asDriver().hasWork());
            const watch = driver.asDriver().pollFd() orelse return error.MissingProxyWatch;
            try std.testing.expectEqual(assoc.control_fd, watch.fd);
            try std.testing.expect(watch.interest.read and !watch.interest.write);
            const deadline = time.monotonicNs() + std.time.ns_per_s;
            if (association_expires) {
                assoc.setup_deadline_ns = deadline;
            } else {
                conn.handshake_deadline_ns = deadline;
            }
            try std.testing.expectEqual(deadline, driver.asDriver().nextDeadlineNs().?);
            try driver.asDriver().onTimeout(deadline - 1, allocator, &out);
            try std.testing.expect(driver.client.conn != null);
            try std.testing.expectEqual(@as(usize, 0), out.items.len);
            const expected = if (association_expires) error.Timeout else error.HandshakeTimeout;
            try std.testing.expectError(expected, driver.asDriver().onTimeout(deadline, allocator, &out));
            try std.testing.expect(driver.client.conn == null);
            try std.testing.expect(driver.asDriver().pollFd() == null);
            try driver.asDriver().onTimeout(deadline, allocator, &out);
            try std.testing.expectEqual(@as(usize, 1), out.items.len);
            try std.testing.expectEqual(expected, out.items[0].err.?);
            try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
            try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
        }
    }
}
