// Application plans resolve upstream protocol and fixed capacity topology before runtime startup.
const std = @import("std");
const wizdns = @import("wizdns");
const planning = wizdns.internals.app.upstream_plan;
const limits = wizdns.runtime.limits;

fn expectPreparedStorage(auto: *wizdns.internals.outbound.dns_client.doh_auto_driver.DohAutoAsyncDriver, storage: anytype, objects: *wizdns.internals.outbound.dns_client.request_objects.Storage) !void {
    const clients = wizdns.internals.outbound.dns_client;
    for (auto.candidates) |candidate| {
        const driver = candidate.driver.?;
        const shared = switch (candidate.protocol) {
            .doh1 => @as(*clients.doh1_driver.Doh1AsyncDriver, @ptrCast(@alignCast(driver.ptr))).requests.storage,
            .doh2 => @as(*clients.doh2_driver.DohAsyncDriver, @ptrCast(@alignCast(driver.ptr))).requests.storage,
            .doh3 => @as(*clients.doh3_driver.Doh3AsyncDriver, @ptrCast(@alignCast(driver.ptr))).requests.storage,
            else => unreachable,
        };
        const shared_objects = switch (candidate.protocol) {
            .doh1 => @as(*clients.doh1_driver.Doh1AsyncDriver, @ptrCast(@alignCast(driver.ptr))).client.objects,
            .doh2 => @as(*clients.doh2_driver.DohAsyncDriver, @ptrCast(@alignCast(driver.ptr))).client.objects,
            .doh3 => @as(*clients.doh3_driver.Doh3AsyncDriver, @ptrCast(@alignCast(driver.ptr))).client.objects,
            else => unreachable,
        };
        try std.testing.expect(shared_objects == objects);
        try std.testing.expect(shared == storage);
        try std.testing.expect(driver.pollFd() == null);
    }
}

const Case = struct {
    protocol: []const u8,
    alpn: ?[]const []const u8 = null,
    capacity: usize,
    drivers: usize,
    workers: usize,
    fallback_h1: usize = 0,
};

test "app upstream plan: protocol topology and physical client storage are derived once across capacity boundaries" {
    const cases = [_]Case{
        .{ .protocol = "udp", .capacity = 1, .drivers = 1, .workers = 1 },
        .{ .protocol = "tcp", .capacity = 3, .drivers = 1, .workers = 1 },
        .{ .protocol = "tcp", .capacity = 5, .drivers = 2, .workers = 1 },
        .{ .protocol = "dot", .capacity = 64, .drivers = 16, .workers = 1 },
        .{ .protocol = "udp", .capacity = 63, .drivers = 1, .workers = 1 },
        .{ .protocol = "udp", .capacity = 127, .drivers = 1, .workers = 1 },
        .{ .protocol = "udp", .capacity = 128, .drivers = 2, .workers = 2 },
        .{ .protocol = "udp", .capacity = 129, .drivers = 2, .workers = 2 },
        .{ .protocol = "tcp", .capacity = 256, .drivers = 64, .workers = 4 },
        .{ .protocol = "doh", .alpn = &.{"http/1.1"}, .capacity = 65, .drivers = 65, .workers = 1 },
        .{ .protocol = "doh", .alpn = &.{ "http/1.1", "h2" }, .capacity = 65, .drivers = 65, .workers = 1 },
        .{ .protocol = "doh", .alpn = &.{ "h3", "h2", "http/1.1" }, .capacity = 256, .drivers = 2, .workers = 2, .fallback_h1 = 254 },
        .{ .protocol = "doh", .alpn = &.{ "h2", "http/1.1" }, .capacity = 1, .drivers = 1, .workers = 1 },
        .{ .protocol = "doh", .alpn = &.{"h2"}, .capacity = 256, .drivers = 4, .workers = 4 },
        .{ .protocol = "doh", .alpn = &.{"h3"}, .capacity = 256, .drivers = 2, .workers = 2 },
        .{ .protocol = "doh", .alpn = &.{ "h3", "h2" }, .capacity = 256, .drivers = 2, .workers = 2 },
        .{ .protocol = "doh", .alpn = &.{ "h2", "h3" }, .capacity = 256, .drivers = 4, .workers = 4 },
        .{ .protocol = "doq", .capacity = 127, .drivers = 1, .workers = 1 },
        .{ .protocol = "doq", .capacity = 255, .drivers = 1, .workers = 1 },
        .{ .protocol = "doq", .capacity = 256, .drivers = 2, .workers = 2 },
        .{ .protocol = "udp", .capacity = 512, .drivers = 8, .workers = 8 },
        .{ .protocol = "doq", .capacity = 512, .drivers = 4, .workers = 4 },
        .{ .protocol = "doh", .alpn = &.{"h3"}, .capacity = 1024, .drivers = 8, .workers = 4 },
        .{ .protocol = "udp", .capacity = 4096, .drivers = 64, .workers = 8 },
        .{ .protocol = "tcp", .capacity = 4096, .drivers = 1024, .workers = 8 },
        .{ .protocol = "doq", .capacity = 4096, .drivers = 32, .workers = 4 },
        .{ .protocol = "doh", .alpn = &.{"http/1.1"}, .capacity = 4096, .drivers = 4096, .workers = 8 },
    };
    for (cases) |case| {
        const plan = try planning.create("matrix", case.protocol, "127.0.0.1", 53, .{ .alpn_protocols = case.alpn }, null, null, 765, case.capacity);
        try std.testing.expectEqual(case.capacity, plan.capacity);
        try std.testing.expectEqual(case.drivers, plan.drivers);
        try std.testing.expectEqual(case.workers, plan.workers);
        try std.testing.expectEqual(case.fallback_h1, plan.fallback_h1_drivers);
        try std.testing.expectEqual(@as(usize, 0), plan.config.protocol_config.request_capacity);
        try std.testing.expectEqual(765, plan.config.protocol_config.timeout_ms);
        try std.testing.expectEqual(53, plan.config.protocol_config.port);
    }
}

test "app upstream plan: omitted capacity and DoH defaults share the config source and invalid protocol fails" {
    const plan = try planning.create("defaults", "doh", "127.0.0.1", 443, null, null, null, null, null);
    try std.testing.expectEqual(limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY, plan.capacity);
    try std.testing.expectEqual(1, plan.drivers);
    try std.testing.expectEqual(63, plan.fallback_h1_drivers);
    try std.testing.expectEqual(1, plan.workers);
    try std.testing.expectEqual(0, plan.config.protocol_config.request_capacity);
    try std.testing.expectEqual(.doh, plan.config.protocol_config.protocol);
    try std.testing.expectEqual(.doh2, plan.config.protocol_type);
    try std.testing.expectError(error.UnsupportedProtocol, planning.create("invalid", "invalid", "127.0.0.1", 53, null, null, null, null, 1));
}

fn initializedFromTemporaryPlan(a: std.mem.Allocator) !wizdns.upstream.ProtocolResolver {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const temp = arena.allocator();
    const alpn = try temp.alloc([]const u8, 2);
    alpn[0] = try temp.dupe(u8, "h2");
    alpn[1] = try temp.dupe(u8, "http/1.1");
    var plan = try planning.create("owned-plan", "doh", try temp.dupe(u8, "127.0.0.1"), 443, .{
        .server_name = try temp.dupe(u8, "planned.example"),
        .insecure_skip_verify = true,
        .alpn_protocols = alpn,
    }, null, null, 345, 256);
    // Consumers honor explicit topology; no lifecycle layer derives workers again from U.
    plan.workers = 2;
    return wizdns.upstream.ProtocolResolver.init(std.testing.io, "owned-plan", a, plan);
}

test "app upstream plan: resolver owns borrowed config and starts exactly the supplied topology" {
    var resolver = try initializedFromTemporaryPlan(std.testing.allocator);
    defer resolver.deinit();
    try std.testing.expectEqualStrings("127.0.0.1", resolver.protocol_config.address);
    try std.testing.expectEqualStrings("planned.example", resolver.protocol_config.tls_config.?.server_name.?);
    try std.testing.expectEqualStrings("h2", resolver.protocol_config.tls_config.?.alpn_protocols.?[0]);
    try std.testing.expectEqualStrings("http/1.1", resolver.protocol_config.tls_config.?.alpn_protocols.?[1]);
    try std.testing.expectEqual(256, resolver.query_limit);
    try std.testing.expectEqual(0, resolver.protocol_config.request_capacity);
    try resolver.ensureRuntime();
    try std.testing.expectEqual(4, resolver.configured_driver_count);
    try std.testing.expectEqual(256, resolver.async_drivers.?.len);
    try std.testing.expectEqual(2, resolver.runtime_event_loop_threads.len);
    try std.testing.expectEqual(2, resolver.runtime_controls.len);
    const storage = resolver.runtime_storage.?;
    const request_storage = resolver.runtime_requests.?;
    try std.testing.expectEqual(512, request_storage.records.len);
    try std.testing.expectEqual(512, resolver.runtime_objects.?.slots.len);
    for (resolver.async_drivers.?[0..4]) |driver| {
        const auto: *wizdns.internals.outbound.dns_client.doh_auto_driver.DohAutoAsyncDriver = @ptrCast(@alignCast(driver.ptr));
        try expectPreparedStorage(auto, request_storage, resolver.runtime_objects.?);
        try std.testing.expectEqual(resolver.runtime_negotiations.?, auto.requests.storage);
        try std.testing.expect(!auto.requests.owns_storage);
    }
    const lanes = resolver.runtime_lanes.ptr;
    try resolver.ensureRuntime();
    try std.testing.expectEqual(storage, resolver.runtime_storage.?);
    try std.testing.expectEqual(request_storage, resolver.runtime_requests.?);
    try std.testing.expectEqual(lanes, resolver.runtime_lanes.ptr);
}

fn initializeOwnedPlan(a: std.mem.Allocator) !void {
    var resolver = try initializedFromTemporaryPlan(a);
    defer resolver.deinit();
    try std.testing.expectEqual(2, resolver.workers);
}

test "app upstream plan: cloning temporary configuration rolls back every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initializeOwnedPlan, .{});
}

test "app upstream plan: shared request storage and partially created drivers roll back before retry" {
    const a = std.testing.allocator;
    for (0..9) |fail_index| {
        const plan = try planning.create("request-rollback", "doh", "127.0.0.1", 443, .{ .server_name = "localhost", .alpn_protocols = &.{"h2"} }, null, null, 1000, 128);
        var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "request-rollback", a, plan);
        defer resolver.deinit();
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        resolver.allocator = failing.allocator();
        defer resolver.allocator = a;
        try std.testing.expectError(error.OutOfMemory, resolver.ensureRuntime());
        try std.testing.expect(resolver.runtime_objects == null);
        try std.testing.expect(resolver.runtime_requests == null);
        try std.testing.expect(resolver.runtime_storage == null);
        try std.testing.expect(resolver.async_drivers == null);
        try std.testing.expectEqual(0, resolver.runtime_lanes.len);
        try std.testing.expectEqual(0, resolver.runtime_event_loop_threads.len);
        try std.testing.expect(!resolver.runtime_ready.load(.acquire));
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        resolver.allocator = a;
        try resolver.ensureRuntime();
        try std.testing.expectEqual(256, resolver.runtime_requests.?.records.len);
        try std.testing.expectEqual(2, resolver.async_drivers.?.len);
        try std.testing.expect(resolver.runtime_ready.load(.acquire));
    }
}

test "app upstream plan: all auto drivers share one negotiation pool and keep one server admission" {
    const a = std.testing.allocator;
    const plan = try planning.create("auto-storage", "doh", "127.0.0.1", 443, .{ .server_name = "localhost" }, null, null, 1000, 256);
    var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "auto-storage", a, plan);
    defer resolver.deinit();
    try resolver.ensureRuntime();
    const storage = resolver.runtime_negotiations.?;
    try std.testing.expectEqual(512, storage.records.len);
    try std.testing.expectEqual(4, resolver.configured_driver_count);
    try std.testing.expectEqual(256, resolver.async_drivers.?.len);
    const AutoDriver = wizdns.internals.outbound.dns_client.doh_auto_driver.DohAutoAsyncDriver;
    for (resolver.async_drivers.?[0..4]) |driver| {
        const auto: *AutoDriver = @ptrCast(@alignCast(driver.ptr));
        try std.testing.expect(auto.requests.storage == storage);
        try std.testing.expect(!auto.requests.owns_storage);
        try expectPreparedStorage(auto, resolver.runtime_requests.?, resolver.runtime_objects.?);
        try std.testing.expect(auto.candidates.len == 2);
    }
    for (resolver.async_drivers.?[4..]) |driver| {
        const h1: *wizdns.internals.outbound.dns_client.doh1_driver.Doh1AsyncDriver = @ptrCast(@alignCast(driver.ptr));
        try std.testing.expect(h1.requests.storage == resolver.runtime_requests.?);
        try std.testing.expect(h1.client.objects == resolver.runtime_objects.?);
        try std.testing.expect(driver.pollFd() == null);
    }
    for (0..256) |_| try std.testing.expect(resolver.tryReserveQuery());
    try std.testing.expect(!resolver.tryReserveQuery());
    for (0..256) |_| resolver.noteQueryFinished();
    try resolver.ensureRuntime();
    try std.testing.expect(storage == resolver.runtime_negotiations.?);
}

test "app upstream plan: negotiation backing and partially initialized candidates roll back before retry" {
    const a = std.testing.allocator;
    for (0..13) |fail_index| {
        const plan = try planning.create("auto-rollback", "doh", "127.0.0.1", 443, .{ .server_name = "localhost" }, null, null, 1000, 128);
        var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "auto-rollback", a, plan);
        defer resolver.deinit();
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        resolver.allocator = failing.allocator();
        defer resolver.allocator = a;
        try std.testing.expectError(error.OutOfMemory, resolver.ensureRuntime());
        try std.testing.expect(resolver.runtime_negotiations == null);
        try std.testing.expect(resolver.runtime_objects == null);
        try std.testing.expect(resolver.runtime_requests == null);
        try std.testing.expect(resolver.runtime_storage == null);
        try std.testing.expect(resolver.async_drivers == null);
        try std.testing.expectEqual(0, resolver.runtime_lanes.len);
        try std.testing.expect(!resolver.runtime_ready.load(.acquire));
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        resolver.allocator = a;
        try resolver.ensureRuntime();
        try std.testing.expectEqual(256, resolver.runtime_negotiations.?.records.len);
        try std.testing.expectEqual(128, resolver.async_drivers.?.len);
    }
}

test "app upstream plan: fixed DoH config is canonical before resolver storage and driver construction" {
    const Protocol = wizdns.wire.dns_transport.Protocol;
    for ([_]struct { alpn: []const []const u8, protocol: Protocol }{
        .{ .alpn = &.{"http/1.1"}, .protocol = .doh1 },
        .{ .alpn = &.{"h2"}, .protocol = .doh2 },
        .{ .alpn = &.{"h3"}, .protocol = .doh3 },
        .{ .alpn = &.{ "h2", "http/1.1" }, .protocol = .doh },
        .{ .alpn = &.{ "http/1.1", "h2" }, .protocol = .doh },
        .{ .alpn = &.{ "h3", "h2" }, .protocol = .doh },
    }) |case| {
        const plan = try planning.create("canonical", "doh", "127.0.0.1", 443, .{ .server_name = "localhost", .alpn_protocols = case.alpn }, null, null, 1000, 1);
        try std.testing.expectEqual(case.protocol, plan.config.protocol_config.protocol);
        try std.testing.expectEqual(.doh, plan.config.display_protocol_type);
        if (case.protocol == .doh3) try std.testing.expectEqual(.tls_1_3, plan.config.protocol_config.tls_config.?.min_version);
        var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "canonical", std.testing.allocator, plan);
        defer resolver.deinit();
        try resolver.ensureRuntime();
        try std.testing.expectEqual(case.protocol == .doh, resolver.runtime_negotiations != null);
        if (case.protocol == .doh) {
            const auto: *wizdns.internals.outbound.dns_client.doh_auto_driver.DohAutoAsyncDriver = @ptrCast(@alignCast(resolver.async_drivers.?[0].ptr));
            try expectPreparedStorage(auto, resolver.runtime_requests.?, resolver.runtime_objects.?);
        }
    }
}

test "app upstream plan: TCP and DoT drivers share the server object pool without a second request record pool" {
    const a = std.testing.allocator;
    const dns = wizdns.internals.outbound.dns_client;
    inline for (.{ dns.tcp.TcpAsyncDriver, dns.dot.DotAsyncDriver }) |Driver| {
        const plan = try planning.create("framed-storage", if (Driver == dns.tcp.TcpAsyncDriver) "tcp" else "dot", "127.0.0.1", 53, .{}, null, null, 1000, 5);
        var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "framed-storage", a, plan);
        defer resolver.deinit();
        try resolver.ensureRuntime();
        const storage = resolver.runtime_objects.?;
        try std.testing.expectEqual(10, storage.slots.len);
        try std.testing.expect(resolver.runtime_requests == null);
        try std.testing.expectEqual(2, resolver.async_drivers.?.len);
        for (resolver.async_drivers.?) |driver| {
            const framed: *Driver = @ptrCast(@alignCast(driver.ptr));
            try std.testing.expect(framed.requests.objects == storage);
            try std.testing.expect(!framed.requests.owns_objects);
        }
    }
}

test "app upstream plan: UDP drivers share live and quarantine storage without per-driver capacity" {
    const a = std.testing.allocator;
    const plan = try planning.create("udp-storage", "udp", "127.0.0.1", 53, null, null, null, 1000, 129);
    var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "udp-storage", a, plan);
    defer resolver.deinit();
    try resolver.ensureRuntime();
    const storage = resolver.runtime_udp.?;
    try std.testing.expectEqual(258, storage.records.records.len);
    try std.testing.expectEqual(2, resolver.async_drivers.?.len);
    try std.testing.expect(resolver.runtime_objects == null and resolver.runtime_requests == null);
    for (resolver.async_drivers.?) |driver| {
        const udp: *wizdns.internals.outbound.dns_client.udp.UdpAsyncDriver = @ptrCast(@alignCast(driver.ptr));
        try std.testing.expect(udp.requests.storage == storage);
        try std.testing.expect(!udp.requests.owns_storage);
        try std.testing.expectEqual(0, udp.config.request_capacity);
    }
}

test "app upstream plan: UDP backing and partial driver creation roll back before retry" {
    const a = std.testing.allocator;
    for (0..7) |fail_index| {
        const plan = try planning.create("udp-rollback", "udp", "127.0.0.1", 53, null, null, null, 1000, 129);
        var resolver = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "udp-rollback", a, plan);
        defer resolver.deinit();
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        resolver.allocator = failing.allocator();
        defer resolver.allocator = a;
        try std.testing.expectError(error.OutOfMemory, resolver.ensureRuntime());
        try std.testing.expect(resolver.runtime_udp == null);
        try std.testing.expect(resolver.async_drivers == null);
        try std.testing.expect(resolver.runtime_storage == null);
        try std.testing.expectEqual(0, resolver.runtime_lanes.len);
        try std.testing.expect(!resolver.runtime_ready.load(.acquire));
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        resolver.allocator = a;
        try resolver.ensureRuntime();
        try std.testing.expectEqual(258, resolver.runtime_udp.?.records.records.len);
        try std.testing.expect(resolver.runtime_ready.load(.acquire));
    }
}
