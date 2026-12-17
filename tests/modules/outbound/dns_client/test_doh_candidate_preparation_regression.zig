// Prepared DoH candidates retain protocol resources across allocation-free reset and activation failure.
const std = @import("std");
const wizdns = @import("wizdns");
const dns = wizdns.internals.outbound.dns_client;
const ssl = wizdns.platform.bindings.ssl;
const driver_pool = wizdns.internals.upstream.resolver.driver_pool;
const Auto = dns.doh_auto_driver.DohAutoAsyncDriver;
const api = dns.async_driver;

fn tlsContext(protocol: @FieldType(dns.protocol.ProtocolConfig, "protocol"), driver: api.AsyncDriver) *ssl.SSL_CTX {
    return switch (protocol) {
        .doh1 => @as(*dns.doh1_driver.Doh1AsyncDriver, @ptrCast(@alignCast(driver.ptr))).client.tls_ctx.?.ctx,
        .doh2 => @as(*dns.doh2_driver.DohAsyncDriver, @ptrCast(@alignCast(driver.ptr))).client.tls_ctx.?.ctx,
        .doh3 => @as(*dns.doh3_driver.Doh3AsyncDriver, @ptrCast(@alignCast(driver.ptr))).client.ssl_ctx,
        else => unreachable,
    };
}

test "DoH preparation: drivers and candidates share only their own server trust store" {
    const allocator = std.testing.allocator;
    const config: dns.protocol.ProtocolConfig = .{
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .alpn_protocols = &.{ "h2", "http/1.1", "h3" } },
        .request_capacity = 4,
    };
    var first: ?[]api.AsyncDriver = try driver_pool.create(std.testing.io, allocator, config, 2, 0);
    defer driver_pool.destroy(allocator, &first);
    var second: ?[]api.AsyncDriver = try driver_pool.create(std.testing.io, allocator, config, 2, 0);
    defer driver_pool.destroy(allocator, &second);

    var stores: [2]*ssl.X509_STORE = undefined;
    for ([_][]api.AsyncDriver{ first.?, second.? }, 0..) |drivers, index| {
        var contexts: [6]*ssl.SSL_CTX = undefined;
        var count: usize = 0;
        for (drivers) |driver| {
            const auto: *Auto = @ptrCast(@alignCast(driver.ptr));
            try std.testing.expectEqual(3, auto.candidates.len);
            for (auto.candidates) |candidate| {
                const ctx = tlsContext(candidate.protocol, candidate.driver.?);
                for (contexts[0..count]) |other| try std.testing.expect(ctx != other);
                contexts[count] = ctx;
                if (count == 0) stores[index] = ssl.SSL_CTX_get_cert_store(ctx);
                try std.testing.expectEqual(stores[index], ssl.SSL_CTX_get_cert_store(ctx));
                count += 1;
            }
        }
    }
    try std.testing.expect(stores[0] != stores[1]);
}

test "DoH preparation: every configured candidate exists before submit and activation never reconstructs drivers" {
    const orders = [_][]const []const u8{
        &.{ "h2", "http/1.1", "h3" },
        &.{ "http/1.1", "h2", "h3" },
        &.{ "h3", "h2", "http/1.1" },
    };
    for (orders) |alpn| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const a = failing.allocator();
        const auto = try Auto.init(std.testing.io, a, .{
            .protocol = .doh,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .server_name = "localhost", .alpn_protocols = alpn },
            .request_capacity = 4,
        });
        defer auto.asDriver().deinit();
        try std.testing.expectEqual(3, auto.candidates.len);
        var addresses: [3]*anyopaque = undefined;
        var tls: [3]*ssl.SSL_CTX = undefined;
        for (auto.candidates, 0..) |candidate, index| {
            const driver = candidate.driver.?;
            addresses[index] = driver.ptr;
            tls[index] = tlsContext(candidate.protocol, driver);
            try std.testing.expect(driver.pollFd() == null);
            try std.testing.expect(driver.nextDeadlineNs() == null);
        }
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        for (0..3) |_| {
            var invalid: api.OwnedQueryRequest = .{ .token = 1, .request_id = "PREP0001".*, .dns_query = &.{}, .deadline_ns = std.math.maxInt(u64) };
            try std.testing.expectError(error.InvalidDnsQuery, auto.asDriver().submitOwned(&invalid, a));
            try std.testing.expect(auto.inner == null);
            try std.testing.expectEqual(0, auto.requests.count);
            for (auto.candidates, 0..) |candidate, index| {
                try std.testing.expect(candidate.driver.?.ptr == addresses[index]);
                try std.testing.expectEqual(tls[index], tlsContext(candidate.protocol, candidate.driver.?));
            }
        }
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "DoH reset: pending active ready and QUIC borrowed records clear without allocating or discarding prepared TLS" {
    inline for (.{ dns.doh1_driver.Doh1AsyncDriver, dns.doh2_driver.DohAsyncDriver, dns.doh3_driver.Doh3AsyncDriver }, .{ .doh1, .doh2, .doh3 }) |Driver, protocol| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const a = failing.allocator();
        var backing = try dns.async_request_tracker.Records(dns.async_request_tracker.Record).Storage.init(a, 8);
        defer backing.deinit();
        const objects = try dns.request_objects.Storage.create(a, 8);
        defer objects.destroy();
        const driver = try Driver.init(std.testing.io, a, .{ .protocol = protocol, .address = "127.0.0.1", .port = 443, .tls_config = .{ .server_name = "localhost" }, .request_capacity = 4, .request_storage = &backing, .request_objects = objects });
        defer driver.asDriver().deinit();
        const original_tls = tlsContext(protocol, driver.asDriver());
        const storage = driver.requests.storage;
        const count: usize = if (protocol == .doh2) 2 else 3;
        for (0..count) |i| try driver.asDriver().submit(.{ .token = i + 1, .request_id = "RESET001".*, .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = std.math.maxInt(u64) }, a);
        if (protocol == .doh1) {
            const first = driver.client.pending_requests.head.?;
            const second = driver.client.pending_requests.head.?.pending_link.next.?;
            const third = driver.client.pending_requests.head.?.pending_link.next.?.pending_link.next.?;
            while (driver.client.pending_requests.pop() != null) {}
            driver.client.pending_requests.push(third);
            driver.client.active_request = first;
            second.reaped = true;
            second.failed = error.ConnectionClosed;
            driver.client.ready_requests.push(second);
        } else {
            const first = driver.client.pending_streams.head.?;
            const second = driver.client.pending_streams.head.?.pending_link.next.?;
            if (protocol == .doh3) {
                const third = driver.client.pending_streams.head.?.pending_link.next.?.pending_link.next.?;
                while (driver.client.pending_streams.pop() != null) {}
                driver.client.pending_streams.push(third);
            } else while (driver.client.pending_streams.pop() != null) {}
            first.active = true;
            first.stream_id = 0;
            driver.client.active_streams.push(first);
            driver.client.objects.bindObject(&driver.client, first.stream_id, first);
            if (protocol == .doh3) {
                first.reaped = true;
                first.response_complete = true;
                first.write_pending = true;
                driver.client.ready_streams.push(first);
                second.active = true;
                second.stream_id = 4;
                second.reaped = true;
                second.response_consumed = true;
                driver.client.active_streams.push(second);
                driver.client.objects.bindObject(&driver.client, second.stream_id, second);
                driver.client.active_writable_streams = 1;
            } else {
                second.reaped = true;
                second.failed = error.ConnectionClosed;
                driver.client.ready_streams.push(second);
                driver.client.io_continuation = true;
            }
        }
        driver.connection_reuse_total = 7;
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        try driver.asDriver().reset();
        try driver.asDriver().reset();
        try std.testing.expectEqual(0, driver.requests.count);
        try std.testing.expectEqual(0, storage.index.count());
        try std.testing.expect(driver.requests.storage == storage);
        try std.testing.expect(driver.asDriver().pollFd() == null);
        try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
        try std.testing.expect(!driver.asDriver().hasWork());
        try std.testing.expectEqual(7, driver.asDriver().metrics().connection_reuse_total);
        try std.testing.expectEqual(original_tls, tlsContext(protocol, driver.asDriver()));
        if (protocol != .doh1) try std.testing.expectEqual(0, driver.client.leased_streams);
        try std.testing.expect(!failing.has_induced_failure);
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        try driver.asDriver().submit(.{ .token = 9, .request_id = "RESET002".*, .dns_query = &.{ 0x56, 0x78 }, .deadline_ns = std.math.maxInt(u64) }, a);
        try std.testing.expectEqual(1, driver.requests.count);
        try std.testing.expectEqual(original_tls, tlsContext(protocol, driver.asDriver()));
    }
}

test "DoH preparation: unsupported reset does not discard another protocol's pending request" {
    const a = std.testing.allocator;
    const udp = try dns.udp.UdpAsyncDriver.init(a, .{ .protocol = .udp, .address = "127.0.0.1", .port = 53, .request_capacity = 1 });
    defer udp.asDriver().deinit();
    try udp.asDriver().submit(.{ .token = 1, .request_id = "NORESET1".*, .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = std.math.maxInt(u64) }, a);
    try std.testing.expectError(error.UnsupportedDriverReset, udp.asDriver().reset());
    try std.testing.expectEqual(1, udp.requests.live_count);
}
