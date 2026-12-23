// Runtime readiness includes owner startup and remains unpublished after allocation failure.
const std = @import("std");
const wizdns = @import("wizdns");
const internal = wizdns.internals;

test "resolver runtime: owner allocation failure preserves lanes for initialization retry" {
    const allocator = std.testing.allocator;
    const driver = try internal.outbound.dns_client.tcp.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();
    var drivers = [_]internal.outbound.dns_client.async_driver.AsyncDriver{driver.asDriver()};
    const storage = try allocator.create(internal.upstream.resolver.runtime_lane.Storage);
    var storage_transferred = false;
    errdefer if (!storage_transferred) allocator.destroy(storage);
    storage.* = try internal.upstream.resolver.runtime_lane.Storage.init(allocator, 8);
    errdefer if (!storage_transferred) storage.deinit();
    var resolver = wizdns.upstream.ProtocolResolver{
        .workers = 1,
        .name = "startup-retry",
        .allocator = allocator,
        .protocol_type = .tcp,
        .query_limit = 8,
        .async_drivers = &drivers,
        .owns_async_drivers = false,
        .runtime_lanes = try internal.upstream.resolver.runtime_lane.alloc(allocator, &drivers, storage),
        .runtime_storage = storage,
    };
    storage_transferred = true;
    defer resolver.deinit();
    const lanes = resolver.runtime_lanes.ptr;
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    resolver.allocator = failing.allocator();
    defer resolver.allocator = allocator;
    try std.testing.expectError(error.OutOfMemory, resolver.ensureRuntime());
    try std.testing.expect(!resolver.runtime_ready.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_event_loop_threads.len);
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_controls.len);
    try std.testing.expect(resolver.runtime_lanes.ptr == lanes);
    try std.testing.expect(resolver.runtime_lanes[0].control == null);

    resolver.allocator = allocator;
    try resolver.ensureRuntime();
    try std.testing.expect(resolver.runtime_ready.load(.acquire));
    try std.testing.expect(resolver.runtime_event_loop_threads.len != 0);
    try std.testing.expect(resolver.runtime_lanes[0].control != null);
    const controls = resolver.runtime_controls.ptr;
    try resolver.ensureRuntime();
    try std.testing.expect(resolver.runtime_controls.ptr == controls);
    try std.testing.expect(resolver.runtime_lanes.ptr == lanes);
}

test "resolver runtime: empty driver topology leaves no shared storage across repeated initialization failures" {
    var drivers: [0]internal.outbound.dns_client.async_driver.AsyncDriver = .{};
    var resolver = wizdns.upstream.ProtocolResolver{
        .workers = 1,
        .name = "empty-runtime",
        .allocator = std.testing.allocator,
        .protocol_type = .tcp,
        .query_limit = 8,
        .async_drivers = &drivers,
    };
    defer resolver.deinit();
    for (0..3) |_| {
        try std.testing.expectError(error.ProtocolHandlerNotInitialized, resolver.ensureRuntime());
        try std.testing.expect(resolver.runtime_storage == null);
        try std.testing.expectEqual(0, resolver.runtime_lanes.len);
        try std.testing.expect(!resolver.runtime_ready.load(.acquire));
    }
}

test "resolver runtime: excess owners roll back owned drivers and allow a corrected plan" {
    var plan = try internal.app.upstream_plan.create("startup", "tcp", "127.0.0.1", 53, null, null, null, null, 1);
    plan.workers = plan.drivers + 1;
    var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "startup", std.testing.allocator, plan);
    defer resolver.deinit();

    try std.testing.expectError(error.ProtocolHandlerNotInitialized, resolver.ensureRuntime());
    try std.testing.expect(!resolver.runtime_ready.load(.acquire));
    try std.testing.expect(resolver.async_drivers == null);
    try std.testing.expect(!resolver.owns_async_drivers);
    try std.testing.expect(resolver.runtime_objects == null);
    try std.testing.expect(resolver.runtime_storage == null);
    try std.testing.expectEqual(0, resolver.runtime_lanes.len);
    try std.testing.expectEqual(0, resolver.runtime_event_loop_threads.len);
    try std.testing.expectEqual(1, resolver.runtime_create_fail_total.load(.acquire));

    resolver.workers = 1;
    try resolver.ensureRuntime();
    try std.testing.expect(resolver.runtime_ready.load(.acquire));
    try std.testing.expectEqual(1, resolver.runtime_warm_total.load(.acquire));
}

test "resolver runtime: DoH QUIC metrics include a nonpreferred H3 candidate only when offered" {
    const mixed = [_][]const u8{ "h2", "h3" };
    const stream = [_][]const u8{ "h2", "http/1.1" };
    for ([_]bool{ true, false }) |offer_h3| {
        const plan = try internal.app.upstream_plan.create("auto", "doh", "127.0.0.1", 443, .{
            .insecure_skip_verify = true,
            .alpn_protocols = if (offer_h3) &mixed else &stream,
        }, null, null, null, 1);
        var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "auto", std.testing.allocator, plan);
        defer resolver.deinit();
        try resolver.ensureRuntime();
        try std.testing.expectEqual(.doh2, resolver.protocol_type);
        const memory = &resolver.runtime_objects.?.quic_memory;
        const allocated = memory.api.malloc.?(64, memory.api.user_data) orelse return error.OutOfMemory;
        defer memory.api.free.?(allocated, memory.api.user_data);
        try std.testing.expect(memory.api.malloc.?(memory.limit_bytes, memory.api.user_data) == null);
        const snapshot = resolver.snapshotMetrics();
        try std.testing.expectEqualStrings("doh", snapshot.protocol);
        try std.testing.expectEqual(if (offer_h3) memory.used_bytes.load(.monotonic) else 0, snapshot.quic_native_used_bytes);
        try std.testing.expectEqual(@as(u64, @intFromBool(offer_h3)), snapshot.quic_native_rejected);
        try std.testing.expectEqual(if (offer_h3) memory.limit_bytes else 0, snapshot.quic_native_capacity_bytes);
    }
}

test "upstream.resolver.runtime_lifecycle: closed admission rejects use" {
    const FakeResolver = struct {
        runtime_gate: @import("wizdns").runtime.lifetime_gate.LifetimeGate = .{},
        runtime_shutdown: std.atomic.Value(bool) = .init(false),
        process_stop: ?*internal.runtime.stop_source.Source = null,
    };
    var resolver: FakeResolver = .{};
    _ = resolver.runtime_gate.close();
    try std.testing.expectError(error.Stopping, internal.upstream.resolver.runtime_lifecycle.beginUse(FakeResolver, &resolver));
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_gate.users());
}
