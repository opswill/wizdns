// Group async contexts survive caller callbacks and reject stale cancellation during new admission.
const std = @import("std");
const wizdns = @import("wizdns");
const fixtures = @import("../../support/upstream_fixtures.zig");
const upstream = wizdns.upstream;
const async_operation = upstream.async_operation;

const Capture = struct {
    entered: std.Io.Event = .unset,
    release_callback: std.Io.Event = .unset,
    block: bool = false,
    succeeded: bool = false,
    failure: ?anyerror = null,

    fn complete(ctx: *anyopaque, _: u64, completion: async_operation.UpstreamCompletion) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        var owned = completion;
        self.succeeded = owned == .ok;
        owned.deinit();
        self.entered.set(std.testing.io);
        if (self.block) self.release_callback.waitUncancelable(std.testing.io);
    }

    fn wait(self: *@This()) !void {
        try self.entered.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
        if (self.failure) |err| return err;
        try std.testing.expect(self.succeeded);
    }
};

const Submission = struct {
    group: *upstream.Group,
    packet: []const u8,
    capture: *Capture,
    published: async_operation.AsyncOperation = .noop(),

    fn publish(ctx: *anyopaque, operation: async_operation.AsyncOperation) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.published = operation;
        return false;
    }

    fn run(self: *@This()) void {
        _ = self.group.submitAsync(.{
            .name = "lifecycle.test",
            .qtype = 1,
            .query_packet = self.packet,
            .request_id = "GROUPOLD".*,
            .generation = 1,
            .deadline_ns = null,
            .completion_ctx = self.capture,
            .completion_fn = Capture.complete,
            .operation_sink = .{ .ctx = self, .publish = publish },
        }) catch |err| {
            self.capture.failure = err;
            self.capture.entered.set(std.testing.io);
        };
    }
};

const CancelPrevious = struct {
    previous: async_operation.CancelData,
    publications: usize = 0,

    fn publish(ctx: *anyopaque, _: async_operation.AsyncOperation) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.publications += 1;
        self.previous.cancel();
        return false;
    }
};

test "upstream.group: retained completion callbacks and stale handles do not cancel new queries" {
    inline for (.{ upstream.Strategy.failover, upstream.Strategy.race }) |strategy| {
        const allocator = std.testing.allocator;
        var primary_driver: fixtures.FakeAsyncDriver = .{ .mode = .ok };
        var backup_driver: fixtures.FakeAsyncDriver = .{ .mode = .ok };
        var primary_drivers = [_]fixtures.async_driver_mod.AsyncDriver{primary_driver.asDriver()};
        var backup_drivers = [_]fixtures.async_driver_mod.AsyncDriver{backup_driver.asDriver()};
        var primary = fixtures.makeServer("primary", allocator, &primary_drivers);
        defer primary.deinit();
        var backup = fixtures.makeServer("backup", allocator, &backup_drivers);
        defer backup.deinit();
        primary.resolver.query_limit = 1;
        backup.resolver.query_limit = 1;
        try primary.resolver.ensureRuntime();
        try backup.resolver.ensureRuntime();
        const members = [_]upstream.Upstream{ .{ .server = &primary }, .{ .server = &backup } };
        var first: Capture = .{ .block = true };
        var second: Capture = .{};
        var group = try upstream.Group.init(std.testing.io, "lifecycle", allocator, &members, strategy);
        defer {
            first.release_callback.set(std.testing.io);
            group.deinit();
        }
        const packet = try fixtures.buildDnsQuery(allocator, 0x1234, "lifecycle.test", 1);
        defer allocator.free(packet);
        // Completion may run inside submit before it returns; keep the test coordinator independent.
        var submission: Submission = .{ .group = &group, .packet = packet, .capture = &first };
        const thread = try std.Thread.spawn(.{}, Submission.run, .{&submission});
        defer {
            first.release_callback.set(std.testing.io);
            thread.join();
        }
        try first.wait();
        var operation = submission.published;
        defer operation.cancel();
        try std.testing.expect(group.lifetime.users() != 0);
        group.async_mutex.lockUncancelable(std.testing.io);
        const registered = group.failover_async_ops.count() + group.race_async_ops.count();
        group.async_mutex.unlock(std.testing.io);
        try std.testing.expectEqual(0, registered);
        var cancel_previous: CancelPrevious = .{ .previous = operation.cancelDataCopy() };
        var next = try group.submitAsync(.{
            .name = "lifecycle.test",
            .qtype = 1,
            .query_packet = packet,
            .request_id = "GROUPNEW".*,
            .generation = 2,
            .deadline_ns = null,
            .completion_ctx = &second,
            .completion_fn = Capture.complete,
            .operation_sink = .{ .ctx = &cancel_previous, .publish = CancelPrevious.publish },
        });
        defer next.cancel();
        try std.testing.expectEqual(1, cancel_previous.publications);
        first.release_callback.set(std.testing.io);
        try second.wait();
        cancel_previous.previous.cancel();
    }
}

fn allocationRollback(allocator: std.mem.Allocator, members: []const upstream.Upstream, strategy: upstream.Strategy, packet: []const u8) !void {
    var group = try upstream.Group.init(std.testing.io, "allocation", allocator, members, strategy);
    defer group.deinit();
    var capture: Capture = .{};
    var operation = try group.submitAsync(.{
        .name = "lifecycle.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "GROUPMEM".*,
        .generation = 1,
        .deadline_ns = wizdns.platform.compat.time.monotonicNs() + std.time.ns_per_s,
        .completion_ctx = &capture,
        .completion_fn = Capture.complete,
    });
    defer operation.cancel();
    try capture.wait();
}

test "upstream.group: allocation failures roll back unpublished contexts and retained lifetimes" {
    const allocator = std.testing.allocator;
    var first_driver: fixtures.FakeAsyncDriver = .{ .mode = .ok };
    var second_driver: fixtures.FakeAsyncDriver = .{ .mode = .ok };
    var first_drivers = [_]fixtures.async_driver_mod.AsyncDriver{first_driver.asDriver()};
    var second_drivers = [_]fixtures.async_driver_mod.AsyncDriver{second_driver.asDriver()};
    var first = fixtures.makeServer("first", allocator, &first_drivers);
    defer first.deinit();
    var second = fixtures.makeServer("second", allocator, &second_drivers);
    defer second.deinit();
    first.resolver.query_limit = 1;
    second.resolver.query_limit = 1;
    try first.resolver.ensureRuntime();
    try second.resolver.ensureRuntime();
    const members = [_]upstream.Upstream{ .{ .server = &first }, .{ .server = &second } };
    const packet = try fixtures.buildDnsQuery(allocator, 0x1234, "lifecycle.test", 1);
    defer allocator.free(packet);

    inline for (.{ upstream.Strategy.failover, upstream.Strategy.race, upstream.Strategy.round_robin, upstream.Strategy.least_inflight, upstream.Strategy.adaptive_score }) |strategy| {
        try std.testing.checkAllAllocationFailures(allocator, allocationRollback, .{ &members, strategy, packet });
    }
}

test "upstream.group: race loser retains its budget until the owner drains cancellation" {
    const allocator = std.testing.allocator;
    const packet = try fixtures.buildDnsQuery(allocator, 1, "lifecycle.test", 1);
    defer allocator.free(packet);
    var blocker: Capture = .{ .block = true };
    var winner: Capture = .{};
    var slow_driver: fixtures.FakeAsyncDriver = .{ .mode = .ok };
    var fast_driver: fixtures.FakeAsyncDriver = .{ .mode = .ok };
    var slow_drivers = [_]fixtures.async_driver_mod.AsyncDriver{slow_driver.asDriver()};
    var fast_drivers = [_]fixtures.async_driver_mod.AsyncDriver{fast_driver.asDriver()};
    var slow = fixtures.makeServer("slow", allocator, &slow_drivers);
    defer slow.deinit();
    var fast = fixtures.makeServer("fast", allocator, &fast_drivers);
    defer fast.deinit();
    slow.resolver.query_limit = 1;
    try slow.resolver.ensureRuntime();
    try fast.resolver.ensureRuntime();
    const members = [_]upstream.Upstream{ .{ .server = &slow }, .{ .server = &fast } };
    {
        var group = try upstream.Group.init(std.testing.io, "race", allocator, &members, .race);
        defer group.deinit();
        defer blocker.release_callback.set(std.testing.io);
        // Delivery releases the first reservation before entering this callback.
        const request: async_operation.AsyncSubmitRequest = .{
            .name = "lifecycle.test",
            .qtype = 1,
            .query_packet = packet,
            .request_id = "BLOCKED1".*,
            .generation = 1,
            .completion_ctx = &blocker,
            .completion_fn = Capture.complete,
        };
        _ = try slow.submitAsync(request);
        try blocker.wait();
        try std.testing.expectEqual(0, slow.resolver.resolver_inflight_count.load(.acquire));

        var submission: Submission = .{ .group = &group, .packet = packet, .capture = &winner };
        submission.run();
        try winner.wait();
        try std.testing.expectEqual(1, slow.resolver.resolver_inflight_count.load(.acquire));
        try std.testing.expectError(error.UpstreamBusy, slow.submitAsync(request));
        try std.testing.expectEqual(1, slow.resolver.transport_budget_rejected_total.load(.acquire));
    }
    try std.testing.expectEqual(0, slow.resolver.resolver_inflight_count.load(.acquire));
}
