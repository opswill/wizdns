// Resolver owners subscribe to process stop independently of local runtime retirement.
const std = @import("std");
const lane_fixture = @import("../../../support/upstream/runtime_lane.zig");
const upstream_blocking = @import("../../../support/dns/upstream_blocking.zig");
const wizdns = @import("wizdns");
const resolver = wizdns.internals.upstream.resolver;
const async_driver = wizdns.internals.outbound.dns_client.async_driver;
const Source = wizdns.internals.runtime.stop_source.Source;
const RuntimeControls = @import("../../../support/upstream/runtime_controls.zig").RuntimeControls;
const compat = wizdns.platform.compat;

const Driver = struct {
    observed: *compat.wakeup.WakeupSocket,
    stop_on_event: ?*Source = null,
    event_release: ?*compat.wakeup.WakeupSocket = null,
    work: bool = true,
    events: usize = 0,

    fn api(self: *Driver) async_driver.AsyncDriver {
        return .{ .ptr = self, .vtable = &.{
            .submit = submit,
            .cancel = cancel,
            .poll_fd = fd,
            .has_work = hasWork,
            .next_deadline_ns = deadline,
            .on_event = event,
            .on_timeout = timeout,
            .metrics = metrics,
            .deinit = deinit,
        } };
    }
    fn cast(ptr: *anyopaque) *Driver {
        return @ptrCast(@alignCast(ptr));
    }
    fn submit(_: *anyopaque, _: async_driver.QueryRequest, _: std.mem.Allocator) !void {}
    fn cancel(_: *anyopaque, _: u64) void {}
    fn fd(_: *anyopaque) ?async_driver.DriverFd {
        return null;
    }
    fn hasWork(ptr: *anyopaque) bool {
        return cast(ptr).work;
    }
    fn deadline(_: *anyopaque) ?u64 {
        return null;
    }
    fn event(ptr: *anyopaque, _: u64, _: async_driver.DriverReady, _: std.mem.Allocator, _: *std.ArrayList(async_driver.QueryResponse)) !void {
        const self = cast(ptr);
        self.events += 1;
        self.work = false;
        if (self.stop_on_event) |source| source.stop();
        self.observed.trigger();
        if (self.event_release) |release| try awaitNotification(release);
    }
    fn timeout(_: *anyopaque, _: u64, _: std.mem.Allocator, _: *std.ArrayList(async_driver.QueryResponse)) !void {}
    fn metrics(_: *anyopaque) async_driver.DriverMetricsSnapshot {
        return .{};
    }
    fn deinit(_: *anyopaque) void {}
};

fn awaitNotification(socket: *compat.wakeup.WakeupSocket) !void {
    const until = compat.time.monotonicNs() + 2 * std.time.ns_per_s;
    while (compat.time.monotonicNs() < until) {
        var fds = [_]compat.poll.pollfd{.{ .fd = socket.recv_sock, .events = @intCast(compat.poll.POLL.IN), .revents = 0 }};
        const count = compat.poll.poll(&fds, compat.time.pollTimeoutMs(until -| compat.time.monotonicNs())) catch |err| {
            if (err == error.Interrupted) continue;
            return err;
        };
        if (count != 0) {
            try std.testing.expect(!compat.poll.hasError(fds[0].revents));
            try socket.drain();
            return;
        }
    }
    return error.OwnerNotificationTimeout;
}

fn runAndNotify(shard: resolver.runtime_event_loop.Shard, done: *compat.wakeup.WakeupSocket) void {
    resolver.runtime_event_loop.run(shard);
    done.trigger();
}

test "resolver process stop wakes idle owner retires subscriptions and preserves local stop isolation" {
    const Mode = enum { before_start, live, local, during_callback };
    for (std.meta.tags(Mode)) |mode| {
        var source: Source = .{};
        defer source.deinit();
        var started = try compat.wakeup.WakeupSocket.init();
        defer started.deinit();
        var done = try compat.wakeup.WakeupSocket.init();
        defer done.deinit();
        var local_stop: std.atomic.Value(bool) = .init(false);
        var drivers = [_]Driver{
            .{ .observed = &started, .stop_on_event = if (mode == .during_callback) &source else null },
            .{ .observed = &started, .work = mode == .during_callback },
        };
        var lanes: [2]resolver.runtime_lane.RuntimeLane = undefined;
        var initialized: usize = 0;
        defer for (lanes[0..initialized]) |*lane| lane_fixture.deinit(lane);
        for (&lanes, &drivers) |*lane, *driver| {
            try lane_fixture.init(lane, std.testing.allocator, driver.api(), 1);
            initialized += 1;
        }
        var controls = try RuntimeControls.init(std.testing.allocator, &lanes, 1);
        defer controls.deinit();
        if (mode == .before_start) source.stop();
        const thread = try std.Thread.spawn(.{}, runAndNotify, .{ resolver.runtime_event_loop.Shard{
            .allocator = std.testing.allocator,
            .lanes = &lanes,
            .stop = &local_stop,
            .process_stop = &source,
            .shard_index = 0,
            .shard_count = 1,
        }, &done });
        var started_result: anyerror!void = {};
        if (mode == .live or mode == .local) {
            started_result = awaitNotification(&started);
            if (mode == .local) {
                local_stop.store(true, .release);
                controls.controls[0].wake();
            } else source.stop();
        }
        const done_result = awaitNotification(&done);
        // Failure cleanup also wakes a stranded owner so the test can report its timeout.
        local_stop.store(true, .release);
        controls.controls[0].wake();
        thread.join();
        try started_result;
        try done_result;
        try std.testing.expect(source.head == null);
        try std.testing.expectEqual(mode != .local, source.isStopped());
        try std.testing.expectEqual(@as(usize, if (mode == .before_start) 0 else 1), drivers[0].events);
        try std.testing.expectEqual(@as(usize, 0), drivers[1].events);
        try std.testing.expect(controls.controls[0].owner.nextLane() == null);
        // A cold-stop must leave the shared source usable, with no retired owner callback.
        source.stop();
        try std.testing.expect(source.head == null);
    }
}

test "resolver process stop rejects runtime warming and query admission before retaining a user" {
    var source: Source = .{};
    defer source.deinit();
    source.stop();
    var instance: wizdns.upstream.ProtocolResolver = .{
        .workers = 1,
        .name = "stopped",
        .allocator = std.testing.allocator,
        .query_limit = 1,
        .protocol_type = .udp,
        .process_stop = &source,
    };
    defer instance.deinit();
    const NoopCompletion = struct {
        fn complete(_: *anyopaque, _: u64, value: wizdns.upstream.async_operation.UpstreamCompletion) void {
            var res = value;
            res.deinit();
        }
    };
    const packet = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 };
    for ([_]bool{ false, true }) |ready| {
        instance.runtime_ready.store(ready, .release);
        try std.testing.expectError(error.Interrupted, instance.ensureRuntime());
        try std.testing.expectError(error.Interrupted, instance.ensureRuntimeEventLoop());
        upstream_blocking.prepare(&instance) catch |err| switch (err) {
            error.Stopping, error.Interrupted => {},
            else => return err,
        };
        try std.testing.expectError(error.Interrupted, instance.submitRuntimeAsync(.{
            .name = "a",
            .qtype = 1,
            .query_packet = &packet,
            .request_id = "stoptest".*,
            .generation = 1,
            .completion_ctx = &instance,
            .completion_fn = NoopCompletion.complete,
        }));
        try std.testing.expectEqual(@as(usize, 0), instance.runtime_gate.users());
        try std.testing.expectEqual(@as(usize, 0), instance.runtime_controls.len);
        try std.testing.expectEqual(@as(usize, 0), instance.runtime_event_loop_threads.len);
        try std.testing.expectEqual(@as(usize, 0), instance.runtime_lanes.len);
    }
}

test "resolver cancellation remains admitted after process stop and before owner terminal drain" {
    const Completion = struct {
        done: *compat.wakeup.WakeupSocket,
        canceled: bool = false,
        fn complete(context: *anyopaque, _: u64, value: wizdns.upstream.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            var result = value;
            self.canceled = result == .canceled;
            result.deinit();
            self.done.trigger();
        }
    };
    var source: Source = .{};
    defer source.deinit();
    var observed = try compat.wakeup.WakeupSocket.init();
    defer observed.deinit();
    var release = try compat.wakeup.WakeupSocket.init();
    defer release.deinit();
    var done = try compat.wakeup.WakeupSocket.init();
    defer done.deinit();
    var driver: Driver = .{ .observed = &observed, .event_release = &release, .work = false };
    var drivers = [_]async_driver.AsyncDriver{driver.api()};
    var instance: wizdns.upstream.ProtocolResolver = .{
        .workers = 1,
        .name = "cancel-stopping",
        .allocator = std.testing.allocator,
        .query_limit = 1,
        .protocol_type = .udp,
        .process_stop = &source,
        .async_drivers = &drivers,
    };
    var released = false;
    defer if (!released) instance.deinit();
    var completion: Completion = .{ .done = &done };
    const packet = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 };
    upstream_blocking.prepare(&instance) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var operation = try instance.submitRuntimeAsync(.{
        .name = "a",
        .qtype = 1,
        .query_packet = &packet,
        .request_id = @splat('C'),
        .generation = 1,
        .completion_ctx = &completion,
        .completion_fn = Completion.complete,
    });
    const started_result = awaitNotification(&observed);
    source.stop();
    operation.cancel();
    const queued_controls = instance.runtime_lanes[0].controls.state().pending;
    release.trigger();
    try started_result;
    try std.testing.expectEqual(@as(usize, 1), queued_controls);
    try awaitNotification(&done);
    try std.testing.expect(completion.canceled);
    var late_cancel = operation.cancelDataCopy();
    instance.deinit();
    released = true;
    late_cancel.cancel();
    try std.testing.expectEqual(@as(usize, 0), instance.runtime_gate.users());
}
