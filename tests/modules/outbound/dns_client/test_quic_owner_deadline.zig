// QUIC transport limits and idle grace preserve protocol and retirement boundaries.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const compat = wizdns.platform.compat;

test "QUIC: advertised transport permits only protocol stream directions" {
    const quic = wizdns.platform.bindings.quic;
    inline for (.{ clients.doq_driver.DoqAsyncDriver, clients.doh3_driver.Doh3AsyncDriver }) |Driver| {
        const h3 = Driver == clients.doh3_driver.Doh3AsyncDriver;
        const driver = try Driver.init(std.testing.io, std.testing.allocator, .{
            .protocol = if (h3) .doh3 else .doq,
            .request_capacity = 1,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        const client = &driver.client;
        const Connection = @typeInfo(@TypeOf(client.conn.?)).pointer.child;
        client.conn = try Connection.init(client, client.allocator, client.ssl_ctx, client.address, client.config.tls_config, null, null, client.config.timeout_ms);
        const conn = if (h3) client.conn.?.ngtcp2_conn.? else client.conn.?.conn.?;
        var encoded: [1024]u8 = undefined;
        const len = quic.c.ngtcp2_conn_encode_local_transport_params2(conn, &encoded, encoded.len);
        try std.testing.expect(len > 0);
        var params: quic.TransportParams = undefined;
        try std.testing.expectEqual(0, quic.c.ngtcp2_transport_params_decode(&params, &encoded, @as(usize, @intCast(len))));
        try std.testing.expectEqual(0, params.initial_max_streams_bidi);
        try std.testing.expectEqual(if (h3) 100 else 0, params.initial_max_streams_uni);
        try std.testing.expectEqual(0, params.initial_max_stream_data_bidi_remote);
        try std.testing.expectEqual(if (h3) 128 * 1024 else 0, params.initial_max_stream_data_uni);
        try std.testing.expectEqual(if (h3) 128 * 1024 else 65537, params.initial_max_stream_data_bidi_local);
        try std.testing.expectEqual(if (h3) 10 * 1024 * 1024 else 20 * 1024 * 1024, params.initial_max_data);
    }
}

test "DoQ and DoH3: grace boundary retains pending packet then retires once" {
    const allocator = std.testing.allocator;
    inline for (.{ clients.doq_driver.DoqAsyncDriver, clients.doh3_driver.Doh3AsyncDriver }) |Driver| {
        for ([_]bool{ false, true }) |timeout| {
            const driver = try Driver.init(std.testing.io, allocator, .{
                .protocol = if (Driver == clients.doq_driver.DoqAsyncDriver) .doq else .doh3,
                .request_capacity = 8,
                .address = "127.0.0.1",
                .port = 443,
                .tls_config = .{ .insecure_skip_verify = true },
            });
            defer driver.asDriver().deinit();
            var addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
            const peer = try compat.socket.socketNonBlockingCloseOnExec(addr.family(), compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
            defer compat.socket.close(peer);
            try compat.socket.bind(peer, addr.sockaddrConst(), addr.getOsSockLen());
            try compat.socket.getsockname(peer, addr.sockaddrMut(), &addr.len);
            driver.client.address = addr;
            const Connection = @typeInfo(@TypeOf(driver.client.conn.?)).pointer.child;
            const conn = try Connection.init(&driver.client, allocator, driver.client.ssl_ctx, addr, driver.client.config.tls_config, null, null, driver.client.config.timeout_ms);
            driver.client.conn = conn;
            driver.client.last_used_ns = compat.time.monotonicNs();
            conn.pending_packet.bytes[0] = 42;
            conn.pending_packet.len = 1;
            conn.io_turn.send_pending = true;
            conn.io_turn.read_pending = true;
            const deadline = driver.client.quiescentCloseDeadlineNs().?;
            try std.testing.expect(!driver.client.closeIdleConnectionIfQuiescent(deadline - 1));
            try std.testing.expectEqual(@as(usize, 1), conn.pending_packet.len);
            try std.testing.expectEqual(@as(u8, 42), conn.pending_packet.bytes[0]);
            try std.testing.expect(driver.asDriver().pollFd() != null);
            var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
            defer out.deinit(allocator);
            _ = if (timeout) try driver.asDriver().onTimeout(deadline, allocator, &out) else try driver.asDriver().onEvent(deadline, .{ .readable = false, .writable = true }, allocator, &out);
            try std.testing.expect(driver.client.conn == null);
            try std.testing.expect(driver.asDriver().pollFd() == null);
            try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
            try driver.asDriver().onTimeout(deadline, allocator, &out);
            try std.testing.expectEqual(@as(usize, 0), out.items.len);
            var bytes: [1]u8 = undefined;
            try std.testing.expectError(error.WouldBlock, compat.net.recv(peer, &bytes, 0));
        }
    }
}

test "QUIC native quota rejects creation restores storage and is shared by protocol clients" {
    const Storage = clients.request_objects.Storage;
    inline for (.{ clients.doq_driver.DoqAsyncDriver, clients.doh3_driver.Doh3AsyncDriver }) |Driver| {
        const storage = try Storage.create(std.testing.allocator, 1);
        defer storage.destroy();
        const full_limit = storage.quic_memory.limit_bytes;
        {
            const driver = try Driver.init(std.testing.io, std.testing.allocator, .{
                .protocol = if (Driver == clients.doh3_driver.Doh3AsyncDriver) .doh3 else .doq,
                .request_objects = storage,
                .address = "127.0.0.1",
                .port = 443,
                .tls_config = .{ .insecure_skip_verify = true },
            });
            defer driver.asDriver().deinit();
            const client = &driver.client;
            const Connection = @typeInfo(@TypeOf(client.conn.?)).pointer.child;
            storage.quic_memory.limit_bytes = 64;
            try std.testing.expectError(error.OutOfMemory, Connection.init(client, client.allocator, client.ssl_ctx, client.address, client.config.tls_config, null, null, client.config.timeout_ms));
            try std.testing.expectEqual(@as(usize, 0), storage.quic_memory.used_bytes.load(.monotonic));
            storage.quic_memory.limit_bytes = full_limit;
            client.conn = try Connection.init(client, client.allocator, client.ssl_ctx, client.address, client.config.tls_config, null, null, client.config.timeout_ms);
            try std.testing.expect(storage.quic_memory.used_bytes.load(.monotonic) > 0);
        }
        try std.testing.expectEqual(@as(usize, 0), storage.quic_memory.used_bytes.load(.monotonic));
    }
}

test "QUIC native construction returns bytes at every allocator failure" {
    inline for (.{ clients.doq_driver.DoqAsyncDriver, clients.doh3_driver.Doh3AsyncDriver }) |Driver| {
        const storage = try clients.request_objects.Storage.create(std.testing.allocator, 1);
        defer storage.destroy();
        const driver = try Driver.init(std.testing.io, std.testing.allocator, .{
            .protocol = if (Driver == clients.doh3_driver.Doh3AsyncDriver) .doh3 else .doq,
            .request_objects = storage,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .insecure_skip_verify = true },
        });
        defer driver.asDriver().deinit();
        const Fixture = struct {
            fn construct(allocator: std.mem.Allocator, owner: *@TypeOf(driver.client)) !void {
                const memory = &owner.objects.quic_memory;
                const previous = memory.allocator;
                memory.allocator = allocator;
                defer memory.allocator = previous;
                const Connection = @typeInfo(@TypeOf(owner.conn.?)).pointer.child;
                const conn = Connection.init(owner, owner.allocator, owner.ssl_ctx, owner.address, owner.config.tls_config, null, null, owner.config.timeout_ms) catch |err| {
                    try std.testing.expectEqual(@as(usize, 0), memory.used_bytes.load(.monotonic));
                    return err;
                };
                conn.deinit();
                try std.testing.expectEqual(@as(usize, 0), memory.used_bytes.load(.monotonic));
            }
        };
        try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.construct, .{&driver.client});
    }
}
