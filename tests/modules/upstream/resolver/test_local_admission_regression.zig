// Local admission cannot change remote health or consume a half-open probe.
const protocol_error = @import("wizdns").platform.bindings.protocol_error;
const std = @import("std");
const wizdns = @import("wizdns");
const buildQuery = @import("../../../support/dns/dns_helpers.zig").buildDnsQuery;

test "resolver local busy rolls back half-open probes without remote penalties" {
    const allocator = std.testing.allocator;
    const udp = try wizdns.internals.outbound.dns_client.udp.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = 53,
        .request_capacity = 1,
    });
    defer udp.asDriver().deinit();
    var drivers = [_]wizdns.internals.outbound.dns_client.async_driver.AsyncDriver{udp.asDriver()};
    var resolver = wizdns.upstream.ProtocolResolver{
        .workers = 1,
        .name = "local-admission",
        .allocator = allocator,
        .protocol_type = .udp,
        .query_limit = 1,
        .async_drivers = &drivers,
    };
    defer resolver.deinit();
    try resolver.ensureRuntime();
    resolver.resolver_inflight_count.store(1, .release);
    defer resolver.resolver_inflight_count.store(0, .release);
    resolver.circuit_open_until_ns.store(1, .release);
    const packet = try buildQuery(allocator, 1, "local.test", 1);
    defer allocator.free(packet);
    var context: u8 = 0;
    for (0..128) |_| {
        try std.testing.expectError(error.UpstreamBusy, resolver.submitRuntimeAsync(.{
            .name = "local.test",
            .qtype = 1,
            .query_packet = packet,
            .request_id = "LOCALBUS".*,
            .generation = 1,
            .completion_ctx = &context,
            .completion_fn = struct {
                fn complete(_: *anyopaque, _: u64, completion: wizdns.upstream.async_operation.UpstreamCompletion) void {
                    var owned = completion;
                    owned.deinit();
                    @panic("rejected submission must not complete");
                }
            }.complete,
        }));
    }
    try std.testing.expectEqual(@as(u64, 0), resolver.failures_total.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), resolver.penalty_ms.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), resolver.circuit_consecutive_failures.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), resolver.circuit_half_open_inflight.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), resolver.circuit_open_until_ns.load(.acquire));
    try std.testing.expectEqual(@as(u64, 128), resolver.transport_budget_rejected_total.load(.acquire));
}

const ResourceFailureDriver = struct {
    const api = wizdns.internals.outbound.dns_client.async_driver;
    token: ?api.QueryToken = null,
    failure: anyerror = error.OutOfMemory,
    reject_on_submit: bool = false,
    submits: std.atomic.Value(usize) = .init(0),
    fn submit(ptr: *anyopaque, request: api.QueryRequest, _: std.mem.Allocator) !void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        _ = self.submits.fetchAdd(1, .release);
        if (self.reject_on_submit) return self.failure;
        self.token = request.token;
    }
    fn cancel(ptr: *anyopaque, _: api.QueryToken) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.token = null;
    }
    fn deadline(_: *anyopaque) ?u64 {
        return null;
    }
    fn fd(_: *anyopaque) ?api.DriverFd {
        return null;
    }
    fn event(ptr: *anyopaque, _: u64, _: api.DriverReady, allocator: std.mem.Allocator, out: *std.ArrayList(api.QueryResponse)) !void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const token = self.token orelse return;
        try out.append(allocator, .{ .token = token, .err = self.failure });
        self.token = null;
    }
    fn timeout(ptr: *anyopaque, now: u64, allocator: std.mem.Allocator, out: *std.ArrayList(api.QueryResponse)) !void {
        return event(ptr, now, .{}, allocator, out);
    }
    fn metrics(_: *anyopaque) api.DriverMetricsSnapshot {
        return .{ .multiplexed_connection_ready = true, .multiplexed_peer_capacity_known = true, .multiplexed_peer_stream_capacity = 1 };
    }
    fn deinit(_: *anyopaque) void {}
    fn driver(self: *@This()) api.AsyncDriver {
        return .{ .ptr = self, .vtable = &.{ .submit = submit, .cancel = cancel, .next_deadline_ns = deadline, .poll_fd = fd, .on_event = event, .on_timeout = timeout, .metrics = metrics, .deinit = deinit } };
    }
};

test "owner resource failure preserves diagnostics without penalizing a half-open remote" {
    const Capture = struct {
        done: std.Io.Event = .unset,
        rejected: bool = false,
        fn complete(ctx: *anyopaque, _: u64, result: wizdns.upstream.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = result;
            defer owned.deinit();
            self.rejected = owned == .rejected and owned.rejected == error.OutOfMemory;
            self.done.set(std.testing.io);
        }
    };
    const bindings = wizdns.platform.bindings;
    for ([_]anyerror{
        protocol_error.fromCode(.http2, bindings.http2.NGHTTP2_ERR_NOMEM, error.Nghttp2SessionMemRecvFailed),
        protocol_error.fromCode(.quic, bindings.quic.c.NGTCP2_ERR_NOMEM, error.ReadPacketFailed),
        protocol_error.fromCode(.http3, bindings.http3.c.NGHTTP3_ERR_NOMEM, error.Http3ReadFailed),
    }) |failure| {
        const allocator = std.testing.allocator;
        var fault: ResourceFailureDriver = .{ .failure = failure };
        var drivers = [_]ResourceFailureDriver.api.AsyncDriver{fault.driver()};
        var resolver: wizdns.upstream.ProtocolResolver = .{
            .workers = 1,
            .name = "local-resource",
            .allocator = allocator,
            .protocol_type = .udp,
            .query_limit = 1,
            .async_drivers = &drivers,
        };
        defer resolver.deinit();
        try resolver.ensureRuntime();
        resolver.circuit_open_until_ns.store(1, .release);
        const packet = try buildQuery(allocator, 1, "local.test", 1);
        defer allocator.free(packet);
        var capture: Capture = .{};
        _ = try resolver.submitRuntimeAsync(.{
            .name = "local.test",
            .qtype = 1,
            .query_packet = packet,
            .request_id = "LOCALRES".*,
            .generation = 1,
            .completion_ctx = &capture,
            .completion_fn = Capture.complete,
        });
        try capture.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
        try std.testing.expect(capture.rejected);
        try std.testing.expectEqual(@as(u64, 1), resolver.allocator_out_of_memory_total.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), resolver.penalty_ms.load(.acquire));
        try std.testing.expectEqual(@as(u32, 0), resolver.circuit_consecutive_failures.load(.acquire));
        try std.testing.expectEqual(@as(u32, 0), resolver.circuit_half_open_inflight.load(.acquire));
        try std.testing.expectEqual(@as(u64, 1), resolver.circuit_open_until_ns.load(.acquire));
    }
}

test "group terminal owner and local resource errors never submit a failover backup" {
    const Capture = struct {
        done: std.Io.Event = .unset,
        canceled: bool = false,
        rejection: ?anyerror = null,
        fn complete(ctx: *anyopaque, _: u64, result: wizdns.upstream.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = result;
            self.canceled = owned == .canceled;
            if (owned == .rejected) self.rejection = owned.rejected;
            owned.deinit();
            self.done.set(std.testing.io);
        }
    };
    const allocator = std.testing.allocator;
    const packet = try buildQuery(allocator, 1, "control.test", 1);
    defer allocator.free(packet);
    for ([_]anyerror{ error.Canceled, error.Stopping, error.Interrupted, error.OutOfMemory, error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded }) |err| {
        for ([_]bool{ false, true }) |during_submit| {
            var primary: ResourceFailureDriver = .{ .failure = err, .reject_on_submit = during_submit };
            var backup: ResourceFailureDriver = .{};
            var drivers = [_][1]ResourceFailureDriver.api.AsyncDriver{ .{primary.driver()}, .{backup.driver()} };
            var servers = [_]wizdns.upstream.Server{
                .{ .name = "primary", .allocator = allocator, .resolver = .{ .workers = 1, .name = "primary", .allocator = allocator, .protocol_type = .udp, .query_limit = 1, .async_drivers = &drivers[0] } },
                .{ .name = "backup", .allocator = allocator, .resolver = .{ .workers = 1, .name = "backup", .allocator = allocator, .protocol_type = .udp, .query_limit = 1, .async_drivers = &drivers[1] } },
            };
            defer for (&servers) |*server| server.deinit();
            for (&servers) |*server| try server.resolver.ensureRuntime();
            const members = [_]wizdns.upstream.Upstream{ .{ .server = &servers[0] }, .{ .server = &servers[1] } };
            var group = try wizdns.upstream.Group.init(std.testing.io, "terminal", allocator, &members, .failover);
            defer group.deinit();
            var capture: Capture = .{};
            _ = try group.submitAsync(.{
                .name = "control.test",
                .qtype = 1,
                .query_packet = packet,
                .request_id = "CONTROL1".*,
                .generation = 1,
                .completion_ctx = &capture,
                .completion_fn = Capture.complete,
            });
            try capture.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
            switch (err) {
                error.Canceled, error.Stopping, error.Interrupted => try std.testing.expect(capture.canceled),
                else => try std.testing.expectEqual(@as(?anyerror, err), capture.rejection),
            }
            try std.testing.expectEqual(@as(usize, 1), primary.submits.load(.acquire));
            try std.testing.expectEqual(@as(usize, 0), backup.submits.load(.acquire));
            try std.testing.expectEqual(@as(u64, 0), servers[0].resolver.penalty_ms.load(.acquire));
        }
    }
}

test "group race local resource errors stop submission and preserve rejection" {
    const Capture = struct {
        done: std.Io.Event = .unset,
        rejection: ?anyerror = null,
        fn complete(ctx: *anyopaque, _: u64, result: wizdns.upstream.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = result;
            if (owned == .rejected) self.rejection = owned.rejected;
            owned.deinit();
            self.done.set(std.testing.io);
        }
    };
    const allocator = std.testing.allocator;
    const packet = try buildQuery(allocator, 2, "race-resource.test", 1);
    defer allocator.free(packet);

    for ([_]anyerror{ error.OutOfMemory, error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded }) |err| {
        // Submit-phase and completion-phase local resource failures preserve the rejection instead of AllUpstreamsFailed.
        for ([_]bool{ true, false }) |during_submit| {
            var first: ResourceFailureDriver = .{ .failure = err, .reject_on_submit = during_submit };
            var second: ResourceFailureDriver = .{ .failure = error.ConnectionRefused, .reject_on_submit = false };
            var drivers = [_][1]ResourceFailureDriver.api.AsyncDriver{ .{first.driver()}, .{second.driver()} };
            var servers = [_]wizdns.upstream.Server{
                .{ .name = "first", .allocator = allocator, .resolver = .{ .workers = 1, .name = "first", .allocator = allocator, .protocol_type = .udp, .query_limit = 1, .async_drivers = &drivers[0] } },
                .{ .name = "second", .allocator = allocator, .resolver = .{ .workers = 1, .name = "second", .allocator = allocator, .protocol_type = .udp, .query_limit = 1, .async_drivers = &drivers[1] } },
            };
            defer for (&servers) |*server| server.deinit();
            for (&servers) |*server| try server.resolver.ensureRuntime();
            const members = [_]wizdns.upstream.Upstream{ .{ .server = &servers[0] }, .{ .server = &servers[1] } };
            var group = try wizdns.upstream.Group.init(std.testing.io, "race-resource", allocator, &members, .race);
            defer group.deinit();
            var capture: Capture = .{};
            _ = try group.submitAsync(.{
                .name = "race-resource.test",
                .qtype = 1,
                .query_packet = packet,
                .request_id = "RACERES1".*,
                .generation = 1,
                .completion_ctx = &capture,
                .completion_fn = Capture.complete,
            });
            try capture.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
            try std.testing.expectEqual(@as(?anyerror, err), capture.rejection);
            try std.testing.expectEqual(@as(u64, 0), servers[0].resolver.penalty_ms.load(.acquire));
        }
    }
}
