// Returned readiness is checked against the driver's current interest and socket roles.
const std = @import("std");
const lane_fixture = @import("../../../support/upstream/runtime_lane.zig");
const RuntimeControls = @import("../../../support/upstream/runtime_controls.zig").RuntimeControls;
const wizdns = @import("wizdns");
const poll = wizdns.platform.compat.poll;
const net = wizdns.platform.compat.net;
const runtime_poll = wizdns.internals.upstream.resolver.runtime_poll;
const DriverFd = wizdns.internals.outbound.dns_client.async_driver.DriverFd;

test "resolver readiness: pausing after wait suppresses old data events but preserves terminal errors" {
    var current: DriverFd = .{ .fd = 11, .interest = .{ .read = true, .write = true } };
    const returned: poll.Revents = @intCast(poll.POLL.IN | poll.POLL.OUT);
    try std.testing.expect(runtime_poll.driverReady(current, 11, returned) != null);
    current.interest = .{ .read = true };
    const read_only = runtime_poll.driverReady(current, 11, returned).?;
    try std.testing.expect(read_only.readable and !read_only.writable);
    current.interest = .{ .write = true };
    const write_only = runtime_poll.driverReady(current, 11, returned).?;
    try std.testing.expect(!write_only.readable and write_only.writable);
    current.interest = .{};
    try std.testing.expect(runtime_poll.driverReady(current, 11, returned) == null);
    for ([_]poll.Revents{ @intCast(poll.POLL.ERR), @intCast(poll.POLL.HUP), @intCast(poll.POLL.NVAL) }) |terminal| {
        const ready = runtime_poll.driverReady(current, 11, returned | terminal).?;
        try std.testing.expect(ready.terminal and !ready.readable and !ready.writable);
    }
    current.fd = 12;
    try std.testing.expect(runtime_poll.driverReady(current, 11, returned | @as(poll.Revents, @intCast(poll.POLL.HUP))) == null);
}

test "resolver readiness: auxiliary source remains read only across socket role changes" {
    var current: DriverFd = .{ .fd = 11, .interest = .{}, .read_watch_fd = 12 };
    const returned: poll.Revents = @intCast(poll.POLL.IN | poll.POLL.OUT);
    const auxiliary = runtime_poll.driverReady(current, 12, returned).?;
    try std.testing.expect(auxiliary.auxiliary and !auxiliary.terminal and !auxiliary.readable and !auxiliary.writable);
    try std.testing.expect(runtime_poll.driverReady(current, 12, @intCast(poll.POLL.OUT)) == null);
    for ([_]poll.Revents{ @intCast(poll.POLL.ERR), @intCast(poll.POLL.HUP), @intCast(poll.POLL.NVAL) }) |terminal| {
        const failed = runtime_poll.driverReady(current, 12, terminal).?;
        try std.testing.expect(failed.auxiliary and !failed.terminal and !failed.readable and !failed.writable);
    }
    current.read_watch_fd = null;
    try std.testing.expect(runtime_poll.driverReady(current, 12, returned) == null);
    current.read_watch_fd = 11;
    const shared = runtime_poll.driverReady(current, 11, returned).?;
    try std.testing.expect(shared.auxiliary and !shared.readable and !shared.writable);
    current.interest.write = true;
    try std.testing.expect(runtime_poll.driverReady(current, 11, returned).?.writable);
}

const async_driver = wizdns.internals.outbound.dns_client.async_driver;
const resolver = wizdns.internals.upstream.resolver;

const BatchDriver = struct {
    fd: DriverFd,
    calls: usize = 0,
    readable: bool = false,
    writable: bool = false,
    auxiliary: bool = false,
    terminal: bool = false,
    nearest: ?u64 = null,
    deadline_reads: usize = 0,
    change_deadline: bool = false,
    after_drive_deadline: ?u64 = null,
    failure: ?anyerror = null,
    submit_failure: ?anyerror = null,
    replacement_fd: ?DriverFd = null,
    ready: [2]?async_driver.QueryResponse = .{ null, null },
    metrics_ready: bool = false,
    timeout_calls: usize = 0,

    fn asDriver(self: *BatchDriver) async_driver.AsyncDriver {
        return .{ .ptr = self, .vtable = &.{
            .submit = submit,
            .cancel = cancel,
            .next_deadline_ns = deadline,
            .poll_fd = pollFd,
            .on_event = onEvent,
            .on_timeout = onTimeout,
            .metrics = metrics,
            .deinit = deinit,
        } };
    }
    fn submit(ptr: *anyopaque, _: async_driver.QueryRequest, _: std.mem.Allocator) !void {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        self.fd.interest = .{ .read = true };
        if (self.replacement_fd) |replacement| self.fd = replacement;
        if (self.submit_failure) |err| {
            self.metrics_ready = false;
            return err;
        }
    }
    fn cancel(ptr: *anyopaque, _: async_driver.QueryToken) void {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        self.metrics_ready = false;
    }
    fn deadline(ptr: *anyopaque) ?u64 {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        self.deadline_reads += 1;
        return self.nearest;
    }
    fn pollFd(ptr: *anyopaque) ?DriverFd {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        return self.fd;
    }
    fn onEvent(ptr: *anyopaque, _: u64, io_ready: async_driver.DriverReady, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        if (self.change_deadline) self.nearest = self.after_drive_deadline;
        self.readable = io_ready.readable;
        self.writable = io_ready.writable;
        self.auxiliary = io_ready.auxiliary;
        self.terminal = io_ready.terminal;
        for (&self.ready) |*response| {
            if (response.*) |value| {
                try out.append(allocator, value);
                response.* = null;
            }
        }
        if (self.failure) |err| {
            self.metrics_ready = false;
            return err;
        }
        return;
    }
    fn onTimeout(ptr: *anyopaque, now: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        self.timeout_calls += 1;
        return onEvent(ptr, now, .{}, allocator, out);
    }
    fn metrics(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        return .{ .multiplexed_connection_ready = self.metrics_ready };
    }
    fn deinit(ptr: *anyopaque) void {
        const self: *BatchDriver = @ptrCast(@alignCast(ptr));
        for (&self.ready) |*response| if (response.*) |*value| {
            value.body.deinit();
        };
    }
    fn complete(_: *anyopaque, response: async_driver.QueryResponse) void {
        var body = response.body;
        body.deinit();
    }
};

test "resolver native batch merges causes rechecks control and prioritizes stop" {
    const allocator = std.testing.allocator;
    const Mode = enum { merged, auxiliary_only, stale_after_control, fresh_after_control, replaced_after_control, stopped };
    inline for (std.meta.tags(Mode)) |mode| {
        var primary = try wizdns.platform.compat.wakeup.WakeupSocket.init();
        defer primary.deinit();
        var auxiliary = try wizdns.platform.compat.wakeup.WakeupSocket.init();
        defer auxiliary.deinit();
        var driver: BatchDriver = .{ .fd = .{
            .fd = primary.recv_sock,
            .interest = .{ .read = true },
            .read_watch_fd = auxiliary.recv_sock,
        } };
        var lane: resolver.runtime_lane.RuntimeLane = undefined;
        try lane_fixture.init(&lane, allocator, driver.asDriver(), 2);
        defer lane_fixture.deinit(&lane);
        var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
        defer controls.deinit();
        const owner = &controls.controls[0].owner;
        var stop: std.atomic.Value(bool) = .init(false);
        var process_stop: wizdns.internals.runtime.stop_source.Source = .{};
        defer process_stop.deinit();
        const shard: resolver.runtime_event_loop.Shard = .{
            .allocator = allocator,
            .lanes = (&lane)[0..1],
            .stop = &stop,
            .shard_index = 0,
            .shard_count = 1,
            .schedule = owner,
            .process_stop = &process_stop,
        };

        var out: std.ArrayList(async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        shard.refreshSchedule(0);
        _ = try owner.wait(0);
        while (owner.nextSocket()) |_| {}
        if (mode != .auxiliary_only) {
            primary.trigger();
            try net.waitReadable(primary.recv_sock, 1000);
        }
        if (mode == .merged or mode == .auxiliary_only) {
            auxiliary.trigger();
            try net.waitReadable(auxiliary.recv_sock, 1000);
        }
        const control_ready = mode == .stale_after_control or mode == .fresh_after_control or mode == .replaced_after_control;
        if (control_ready) {
            try std.testing.expect(lane.tryReserve(2));
            _ = try lane.submit(.{
                .token = 1,
                .request_id = @splat('B'),
                .dns_query = &.{ 1, 2 },
                .deadline_ns = std.math.maxInt(u64),
            }, .{ .ctx = &driver, .complete = BatchDriver.complete }, null);
        }
        const batch = try owner.wait(1000);
        // Readiness is a nonblocking hint; replacing the socket must revoke the old cause.
        if (mode == .replaced_after_control) driver.replacement_fd = .{ .fd = auxiliary.recv_sock, .interest = .{ .read = true } };
        if (mode == .stale_after_control) try primary.drain();
        if (mode == .stopped) process_stop.stop();
        const stopped = try resolver.runtime_event_loop.dispatchReadyBatch(shard, batch, &out);
        try std.testing.expectEqual(mode == .stopped, stopped);
        try std.testing.expectEqual(@as(usize, switch (mode) {
            .merged, .auxiliary_only, .stale_after_control, .fresh_after_control, .replaced_after_control => 1,
            .stopped => 0,
        }), driver.calls);
        try std.testing.expectEqual(mode == .merged or mode == .fresh_after_control or mode == .stale_after_control, driver.readable);
        try std.testing.expect(!driver.writable);
        try std.testing.expectEqual(mode == .merged or mode == .auxiliary_only, driver.auxiliary);
        try std.testing.expect(!driver.terminal);
        try std.testing.expectEqual(@as(usize, 0), driver.timeout_calls);
    }
}

test "resolver: partial event and timeout completions survive a later driver error" {
    const Capture = struct {
        responses: [2]async_driver.QueryResponse = undefined,
        count: usize = 0,
        fn complete(ptr: *anyopaque, response: async_driver.QueryResponse) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.responses[self.count] = response;
            self.count += 1;
        }
        fn deinit(self: *@This()) void {
            for (self.responses[0..self.count]) |*response| response.body.deinit();
            self.count = 0;
        }
    };
    const allocator = std.testing.allocator;
    for ([_]bool{ false, true }) |timeout| {
        var body_allocator = std.testing.FailingAllocator.init(allocator, .{});
        var driver: BatchDriver = .{
            .fd = .{ .fd = poll.INVALID_FD, .interest = .{} },
            .nearest = if (timeout) 0 else null,
            .failure = error.InjectedDriveFailure,
            .metrics_ready = true,
        };
        defer driver.asDriver().deinit();
        var capture: Capture = .{};
        defer capture.deinit();
        var lane: resolver.runtime_lane.RuntimeLane = undefined;
        try lane_fixture.init(&lane, allocator, driver.asDriver(), 2);
        defer lane_fixture.deinit(&lane);
        var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
        defer controls.deinit();
        for (1..3) |token| {
            try std.testing.expect(lane.tryReserve(2));
            _ = try lane.submit(.{ .token = token, .request_id = @splat('P'), .dns_query = &.{ 1, 2 }, .deadline_ns = 100 }, .{ .ctx = &capture, .complete = Capture.complete }, null);
        }

        try std.testing.expect(lane.drainControlQueues(allocator));
        driver.ready[0] = .{ .token = 1, .body = async_driver.ResponseBody.allocatorOwned(body_allocator.allocator(), try body_allocator.allocator().dupe(u8, "done")) };
        driver.ready[1] = .{ .token = 99, .body = async_driver.ResponseBody.allocatorOwned(body_allocator.allocator(), try body_allocator.allocator().dupe(u8, "late")) };
        var out: std.ArrayList(async_driver.QueryResponse) = .empty;
        defer {
            for (out.items) |*response| response.body.deinit();
            out.deinit(allocator);
        }
        try std.testing.expect(lane.capacitySnapshot().connection_ready);
        const deadline_reads = driver.deadline_reads;
        try std.testing.expectError(error.InjectedDriveFailure, lane.driveOwned(100, .{ .readable = !timeout, .writable = false }, allocator, &out));
        try std.testing.expectEqual(deadline_reads + @as(usize, if (timeout) 1 else 0), driver.deadline_reads);
        try std.testing.expectEqual(@as(usize, if (timeout) 1 else 0), driver.timeout_calls);
        try std.testing.expectEqual(@as(usize, 1), capture.count);
        try std.testing.expectEqual(@as(u64, 1), capture.responses[0].token);
        try std.testing.expect(capture.responses[0].err == null);
        try std.testing.expectEqualStrings("done", capture.responses[0].body.slice());
        try std.testing.expectEqual(@as(usize, 4), body_allocator.freed_bytes);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try std.testing.expectEqual(@as(usize, 1), lane.inflight());
        try std.testing.expect(!lane.capacitySnapshot().connection_ready);
        lane.failActive(error.InjectedDriveFailure);
        try std.testing.expectEqual(@as(usize, 2), capture.count);
        try std.testing.expectEqual(@as(u64, 2), capture.responses[1].token);
        try std.testing.expectEqual(error.InjectedDriveFailure, capture.responses[1].err.?);
        try std.testing.expectEqual(@as(usize, 0), lane.inflight());
        capture.deinit();
        try std.testing.expectEqual(@as(usize, 8), body_allocator.freed_bytes);
    }
}

test "resolver: control rejection cancellation and failActive refresh capacity without I/O" {
    const allocator = std.testing.allocator;
    const Mode = enum { rejected_submit, canceled_before_submit, failed_active, stopped_with_cancel };
    for (std.meta.tags(Mode)) |mode| {
        var driver: BatchDriver = .{
            .fd = .{ .fd = poll.INVALID_FD, .interest = .{} },
            .metrics_ready = true,
            .submit_failure = if (mode == .rejected_submit) error.InjectedSubmitFailure else null,
        };
        var lane: resolver.runtime_lane.RuntimeLane = undefined;
        try lane_fixture.init(&lane, allocator, driver.asDriver(), 1);
        defer lane_fixture.deinit(&lane);
        var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
        defer controls.deinit();
        try std.testing.expect(lane.capacitySnapshot().connection_ready);
        try std.testing.expect(lane.tryReserve(1));
        _ = try lane.submit(.{ .token = 1, .request_id = @splat('C'), .dns_query = &.{ 1, 2 }, .deadline_ns = 100 }, .{ .ctx = &driver, .complete = BatchDriver.complete }, null);

        if (mode == .stopped_with_cancel) {
            _ = lane.drainControlQueues(allocator);
            lane.cancel(1);
            lane.stopOwned(error.Stopping);
            try std.testing.expect(!lane.capacitySnapshot().connection_ready);
            try std.testing.expectEqual(@as(usize, 0), lane.inflight());
            try std.testing.expect(!lane.hasControlWork());
            continue;
        }
        if (mode == .canceled_before_submit) lane.cancel(1);
        const needs_drive = lane.drainControlQueues(allocator);
        if (mode == .failed_active) {
            try std.testing.expect(needs_drive);
            try std.testing.expect(lane.capacitySnapshot().connection_ready);
            lane.failActive(error.InjectedDriveFailure);
        } else try std.testing.expect(!needs_drive);
        try std.testing.expect(!lane.capacitySnapshot().connection_ready);
        try std.testing.expectEqual(@as(usize, 0), driver.calls);
        try std.testing.expectEqual(@as(usize, 0), lane.inflight());
        try std.testing.expect(!lane.hasControlWork());
        try std.testing.expect(RuntimeControls.isDrained(&lane));
    }
}

test "resolver owner deadlines: due snapshot fairness readiness failure reschedule and removal" {
    const allocator = std.testing.allocator;
    var sockets: [3]wizdns.platform.compat.wakeup.WakeupSocket = undefined;
    var initialized: usize = 0;
    defer for (sockets[0..initialized]) |*socket| socket.deinit();
    for (&sockets) |*socket| {
        socket.* = try wizdns.platform.compat.wakeup.WakeupSocket.init();
        initialized += 1;
    }
    var drivers: [3]BatchDriver = undefined;
    var lanes: [3]resolver.runtime_lane.RuntimeLane = undefined;
    var lane_count: usize = 0;
    defer for (lanes[0..lane_count]) |*lane| lane_fixture.deinit(lane);
    for (&drivers, &lanes, 0..) |*driver, *lane, index| {
        driver.* = .{ .fd = .{ .fd = sockets[index].recv_sock, .interest = .{ .read = true } }, .nearest = std.math.maxInt(u64) };
        try lane_fixture.init(lane, allocator, driver.asDriver(), 1);
        lane_count += 1;
    }
    var controls = try RuntimeControls.init(allocator, &lanes, 1);
    defer controls.deinit();
    const schedule = &controls.controls[0].owner;
    var stop: std.atomic.Value(bool) = .init(false);
    const shard: resolver.runtime_event_loop.Shard = .{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .schedule = schedule,
    };
    for (0..3) |index| shard.refreshSchedule(index);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    for (drivers) |driver| try std.testing.expectEqual(@as(usize, 0), driver.calls);
    drivers[0].nearest = 0;
    drivers[1].nearest = 0;
    shard.refreshSchedule(0);
    shard.refreshSchedule(1);
    // A perpetually overdue lane cannot keep another due lane out of this turn.
    sockets[1].trigger();
    try net.waitReadable(sockets[1].recv_sock, 1000);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expectEqual(@as(usize, 1), drivers[0].timeout_calls);
    try std.testing.expectEqual(@as(usize, 1), drivers[1].calls);
    try std.testing.expectEqual(@as(usize, 0), drivers[1].timeout_calls);
    try std.testing.expect(drivers[1].readable);
    try std.testing.expectEqual(@as(usize, 1), drivers[2].deadline_reads);
    try std.testing.expectEqual(@as(usize, 0), drivers[2].calls);
    drivers[0].change_deadline = true;
    drivers[0].after_drive_deadline = std.math.maxInt(u64);
    drivers[1].change_deadline = true;
    drivers[1].failure = error.InjectedDriveFailure;
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expectEqual(@as(usize, 2), drivers[0].calls);
    try std.testing.expectEqual(@as(usize, 2), drivers[1].calls);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    try std.testing.expect(schedule.nextLane() == null);
    drivers[2].nearest = 0;
    shard.refreshSchedule(2);
    // Cancel even an already-collected expiry before callback delivery.
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    drivers[2].nearest = null;
    shard.refreshSchedule(2);
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expectEqual(@as(usize, 0), drivers[2].calls);
    drivers[2].nearest = 0;
    shard.refreshSchedule(2);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    schedule.clearLanes();
    try std.testing.expect(schedule.nextLane() == null);
}

test "lane queue timestamps belong to publication and actual owner submission" {
    const Probe = struct {
        queued_ns: u64 = 0,
        started_ns: u64 = 0,
        fn queued(ctx: *anyopaque, now_ns: u64) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.queued_ns = now_ns;
        }
        fn started(ctx: *anyopaque, now_ns: u64) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.started_ns = now_ns;
        }
    };
    const allocator = std.testing.allocator;
    var driver: BatchDriver = .{ .fd = .{ .fd = 11, .interest = .{} } };
    var lane: resolver.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.asDriver(), 1);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    var probe: Probe = .{};
    try std.testing.expect(lane.tryReserve(1));
    _ = try lane.submit(.{ .token = 1, .request_id = @splat('Q'), .dns_query = &.{ 1, 2 }, .deadline_ns = std.math.maxInt(u64) }, .{
        .ctx = &probe,
        .complete = BatchDriver.complete,
        .queued = Probe.queued,
        .driver_started = Probe.started,
    }, null);
    try std.testing.expect(probe.queued_ns != 0);
    try std.testing.expectEqual(@as(u64, 0), probe.started_ns);
    const before_drain = wizdns.platform.compat.time.monotonicNs();
    _ = lane.drainControlQueues(allocator);
    try std.testing.expect(probe.queued_ns <= before_drain);
    try std.testing.expect(probe.started_ns >= before_drain);
    lane.stopOwned(error.Stopping);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}
