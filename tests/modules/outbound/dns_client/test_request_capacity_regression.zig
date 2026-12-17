// Explicit physical request capacity rejects missing layouts and bounds every standalone protocol store.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;

const multiplexed = .{
    .{ dns.doh2_driver.DohAsyncDriver, .doh2 },
    .{ dns.doh3_driver.Doh3AsyncDriver, .doh3 },
    .{ dns.doq_driver.DoqAsyncDriver, .doq },
};

test "outbound capacity: missing physical layout fails before allocation or address resolution" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    const a = failing.allocator();
    inline for (multiplexed) |entry| {
        const config: dns.protocol.ProtocolConfig = .{ .protocol = entry[1], .address = "invalid.invalid", .port = 443, .tls_config = .{} };
        const Client = switch (entry[1]) {
            .doh2 => dns.doh2_client.DohClient,
            .doh3 => dns.doh3_client.Doh3Client,
            .doq => dns.doq_client.DoqClient,
            else => unreachable,
        };
        try std.testing.expectError(error.InvalidCapacity, Client.init(std.testing.io, a, config));
    }
    try std.testing.expectError(error.InvalidCapacity, dns.udp.UdpAsyncDriver.init(a, .{ .protocol = .udp, .address = "invalid.invalid", .port = 53 }));
    try std.testing.expectError(error.InvalidCapacity, dns.udp.UdpAsyncDriver.init(a, .{ .protocol = .udp, .address = "invalid.invalid", .port = 53, .request_capacity = @as(usize, std.math.maxInt(u16)) + 1 }));
    try std.testing.expectError(error.InvalidCapacity, dns.doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, a, .{ .protocol = .doh, .address = "invalid.invalid", .port = 443, .tls_config = .{} }));
    try std.testing.expect(!failing.has_induced_failure);
}

test "outbound capacity: explicit slots bound handle and stream records without multiplication or defaults" {
    const a = std.testing.allocator;
    inline for (multiplexed) |entry| {
        for ([_]usize{ 1, 3, 5 }) |capacity| {
            const driver = try entry[0].init(std.testing.io, a, .{ .protocol = entry[1], .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_capacity = capacity });
            defer driver.asDriver().deinit();
            try std.testing.expectEqual(capacity, driver.requests.storage.records.len);
            for (0..capacity) |index| try driver.asDriver().submit(.{ .token = index + 1, .request_id = "CAPACITY".*, .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = std.math.maxInt(u64) }, a);
            try std.testing.expectEqual(capacity, driver.requests.count);
            try std.testing.expectEqual(capacity, driver.client.leased_streams);
            try std.testing.expectError(error.UpstreamBusy, driver.asDriver().submit(.{ .token = capacity + 1, .request_id = "CAPACITY".*, .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = std.math.maxInt(u64) }, a));
            try std.testing.expectError(error.UpstreamBusy, driver.client.submitAsync(&.{ 0x12, 0x34 }, std.math.maxInt(u64)));
        }
    }
    for ([_]usize{ 1, 3, 5 }) |capacity| {
        const auto = try dns.doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, a, .{ .protocol = .doh, .address = "127.0.0.1", .port = 443, .tls_config = .{ .alpn_protocols = &.{ "h2", "h3" } }, .request_capacity = capacity });
        defer auto.asDriver().deinit();
        try std.testing.expectEqual(capacity, auto.requests.storage.records.len);
        const h2: *dns.doh2_driver.DohAsyncDriver = @ptrCast(@alignCast(auto.candidates[0].driver.?.ptr));
        const h3: *dns.doh3_driver.Doh3AsyncDriver = @ptrCast(@alignCast(auto.candidates[1].driver.?.ptr));
        try std.testing.expectEqual(capacity, h2.requests.storage.records.len);
        try std.testing.expectEqual(capacity, h3.requests.storage.records.len);
    }
}
