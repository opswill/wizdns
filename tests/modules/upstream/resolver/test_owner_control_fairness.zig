// Production resolver owners consume control notifications and share turns with expired timers.
const std = @import("std");
const lane_fixture = @import("../../../support/upstream/runtime_lane.zig");
const RuntimeControls = @import("../../../support/upstream/runtime_controls.zig").RuntimeControls;
const wizdns = @import("wizdns");
const resolver = wizdns.internals.upstream.resolver;
const async_driver = wizdns.internals.outbound.dns_client.async_driver;
const wakeup = wizdns.platform.compat.wakeup;
const poll = wizdns.platform.compat.poll;
const net = wizdns.platform.compat.net;
const time = wizdns.platform.compat.time;

const Driver = struct {
    stop: *std.atomic.Value(bool),
    observed: *wakeup.WakeupSocket,
    socket: ?poll.socket_t = null,
    expired: bool = false,
    work: bool = false,
    work_runs: usize = 0,
    finish_after_work: usize = 0,
    ready_on_work: ?*wakeup.WakeupSocket = null,
    finish_on_read: bool = false,
    finish_on_cancel: bool = false,
    stop_after_submits: usize = 0,
    complete_queries: bool = false,
    token: ?u64 = null,
    submits: usize = 0,
    cancels: usize = 0,
    events: usize = 0,
    timeouts: usize = 0,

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
    fn submit(ptr: *anyopaque, request: async_driver.QueryRequest, _: std.mem.Allocator) !void {
        const self = cast(ptr);
        self.submits += 1;
        if (self.stop_after_submits != 0 and self.submits >= self.stop_after_submits)
            self.stop.store(true, .release);
        self.token = request.token;
        if (self.finish_on_cancel) self.observed.trigger();
    }
    fn cancel(ptr: *anyopaque, _: u64) void {
        const self = cast(ptr);
        self.cancels += 1;
        self.token = null;
        if (self.finish_on_cancel) self.stop.store(true, .release);
    }
    fn fd(ptr: *anyopaque) ?async_driver.DriverFd {
        const self = cast(ptr);
        return .{ .fd = self.socket orelse return null, .interest = .{ .read = true } };
    }
    fn hasWork(ptr: *anyopaque) bool {
        return cast(ptr).work;
    }
    fn deadline(ptr: *anyopaque) ?u64 {
        return if (cast(ptr).expired) 0 else null;
    }
    fn event(ptr: *anyopaque, _: u64, io_ready: async_driver.DriverReady, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        const self = cast(ptr);
        self.events += 1;
        if (self.work) {
            self.work_runs += 1;
            if (self.work_runs == 1) {
                if (self.ready_on_work) |ready| ready.trigger();
            }
            if (self.finish_after_work != 0 and self.work_runs >= self.finish_after_work) {
                self.work = false;
                self.stop.store(true, .release);
                self.observed.trigger();
            }
        }
        if (io_ready.readable and self.finish_on_read) {
            self.stop.store(true, .release);
            self.observed.trigger();
        }
        if (self.complete_queries) {
            if (self.token) |token| {
                try out.append(allocator, .{ .token = token });
                self.token = null;
            }
        }
        return;
    }
    fn timeout(ptr: *anyopaque, _: u64, _: std.mem.Allocator, _: *std.ArrayList(async_driver.QueryResponse)) !void {
        cast(ptr).timeouts += 1;
        return;
    }
    fn metrics(_: *anyopaque) async_driver.DriverMetricsSnapshot {
        return .{};
    }
    fn deinit(_: *anyopaque) void {}
};

fn awaitNotification(socket: *wakeup.WakeupSocket) !void {
    const until = time.monotonicNs() + 2 * std.time.ns_per_s;
    while (time.monotonicNs() < until) {
        var fds = [_]poll.pollfd{.{ .fd = socket.recv_sock, .events = @intCast(poll.POLL.IN), .revents = 0 }};
        const count = poll.poll(&fds, time.pollTimeoutMs(until -| time.monotonicNs())) catch |err| {
            if (err == error.Interrupted) continue;
            return err;
        };
        if (count != 0) {
            try std.testing.expect(!poll.hasError(fds[0].revents));
            try socket.drain();
            return;
        }
    }
    return error.OwnerNotificationTimeout;
}

const Sink = struct {
    lane: *resolver.runtime_lane.RuntimeLane,
    stop: *std.atomic.Value(bool),
    observed: *wakeup.WakeupSocket,
    seen: usize = 0,
    dropped: usize = 0,
    repeat: usize = 0,
    failure: ?anyerror = null,

    fn publish(self: *Sink, token: u64) !void {
        if (!self.lane.tryReserve(2)) return error.ReservationFailed;
        errdefer self.lane.releaseReservation();
        _ = try self.lane.submit(.{ .token = token, .request_id = @splat('N'), .dns_query = &.{ 1, 2 }, .deadline_ns = std.math.maxInt(u64) }, .{ .ctx = self, .complete = complete, .drop = drop }, null);
    }
    fn complete(ptr: *anyopaque, response: async_driver.QueryResponse) void {
        const self: *Sink = @ptrCast(@alignCast(ptr));
        var body = response.body;
        body.deinit();
        self.seen += 1;
        if (response.err) |err| self.failure = err;
        if (self.failure == null and self.seen < self.repeat) {
            self.publish(self.seen + 1) catch |err| {
                self.failure = err;
            };
            if (self.failure == null) return;
        }
        self.stop.store(true, .release);
        self.observed.trigger();
    }
    fn drop(ptr: *anyopaque) void {
        const self: *Sink = @ptrCast(@alignCast(ptr));
        self.dropped += 1;
        self.observed.trigger();
    }
};

test "resolver owner: persistent expired timer yields to another lane socket" {
    const allocator = std.testing.allocator;
    var observed = try wakeup.WakeupSocket.init();
    defer observed.deinit();
    var ready = try wakeup.WakeupSocket.init();
    defer ready.deinit();
    var stop: std.atomic.Value(bool) = .init(false);
    var drivers = [_]Driver{
        .{ .stop = &stop, .observed = &observed, .expired = true },
        .{ .stop = &stop, .observed = &observed, .work = true, .ready_on_work = &ready },
        .{ .stop = &stop, .observed = &observed, .socket = ready.recv_sock, .finish_on_read = true },
    };
    var lanes: [3]resolver.runtime_lane.RuntimeLane = undefined;
    var initialized: usize = 0;
    defer for (lanes[0..initialized]) |*lane| lane_fixture.deinit(lane);
    for (&lanes, &drivers) |*lane, *driver| {
        try lane_fixture.init(lane, allocator, driver.api(), 2);
        initialized += 1;
    }
    var controls = try RuntimeControls.init(allocator, &lanes, 1);
    defer controls.deinit();
    const owner = try std.Thread.spawn(.{}, resolver.runtime_event_loop.run, .{resolver.runtime_event_loop.Shard{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
    }});
    const result = awaitNotification(&observed);
    stop.store(true, .release);
    controls.controls[0].wake();
    owner.join();
    try result;
    try std.testing.expect(drivers[0].timeouts > 0);
    try std.testing.expect(drivers[1].work_runs > 0);
    try std.testing.expectEqual(@as(usize, 1), drivers[2].events);
    try std.testing.expect(controls.controls[0].owner.nextLane() == null);
}

test "resolver owner: prestart publication reentrant completion and cancellation need only notifications" {
    const allocator = std.testing.allocator;
    const Mode = enum { reentrant, live_cancel, pre_cancel, timer_cancel };
    for (std.meta.tags(Mode)) |mode| {
        const cancel = mode != .reentrant;
        var observed = try wakeup.WakeupSocket.init();
        defer observed.deinit();
        var stop: std.atomic.Value(bool) = .init(false);
        var driver: Driver = .{ .stop = &stop, .observed = &observed, .complete_queries = !cancel, .finish_on_cancel = cancel, .expired = mode == .timer_cancel, .work = mode == .live_cancel };
        var lane: resolver.runtime_lane.RuntimeLane = undefined;
        try lane_fixture.init(&lane, allocator, driver.api(), 2);
        defer lane_fixture.deinit(&lane);
        var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
        defer controls.deinit();
        var sink: Sink = .{ .lane = &lane, .stop = &stop, .observed = &observed, .repeat = 16 };
        try sink.publish(1);
        if (mode == .pre_cancel) lane.cancel(1);
        const owner = try std.Thread.spawn(.{}, resolver.runtime_event_loop.run, .{resolver.runtime_event_loop.Shard{
            .allocator = allocator,
            .lanes = (&lane)[0..1],
            .stop = &stop,
            .shard_index = 0,
            .shard_count = 1,
        }});
        var result = awaitNotification(&observed);
        const notified = if (result) true else |_| false;
        if (notified and cancel and mode != .pre_cancel and !stop.load(.acquire)) {
            lane.cancel(1);
            result = awaitNotification(&observed);
        }
        stop.store(true, .release);
        lane.control.?.wake();
        owner.join();
        try result;
        try std.testing.expect(sink.failure == null);
        try std.testing.expectEqual(@as(usize, if (mode == .pre_cancel) 0 else if (cancel) 1 else 16), driver.submits);
        try std.testing.expectEqual(@as(usize, if (cancel) 1 else 0), driver.cancels);
        try std.testing.expectEqual(@as(usize, if (cancel) 0 else 16), sink.seen);
        try std.testing.expectEqual(@as(usize, if (cancel) 1 else 0), sink.dropped);
        try std.testing.expect(RuntimeControls.isDrained(&lane));
    }
}

test "resolver runnable queue deduplicates snapshots discards stale work and stops dispatch" {
    const allocator = std.testing.allocator;
    var observed = try wakeup.WakeupSocket.init();
    defer observed.deinit();
    var stop: std.atomic.Value(bool) = .init(false);
    var drivers = [_]Driver{
        .{ .stop = &stop, .observed = &observed, .work = true },
        .{ .stop = &stop, .observed = &observed, .work = true },
    };
    var lanes: [2]resolver.runtime_lane.RuntimeLane = undefined;
    var initialized: usize = 0;
    defer for (lanes[0..initialized]) |*lane| lane_fixture.deinit(lane);
    for (&lanes, &drivers) |*lane, *driver| {
        try lane_fixture.init(lane, allocator, driver.api(), 1);
        initialized += 1;
    }
    var controls = try RuntimeControls.init(allocator, &lanes, 1);
    defer controls.deinit();
    const schedule = &controls.controls[0].owner;
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    const shard: resolver.runtime_event_loop.Shard = .{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .schedule = schedule,
    };
    for (0..5) |_| for (0..lanes.len) |index| shard.refreshSchedule(index);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    drivers[1].work = false;
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expectEqual(@as(usize, 1), drivers[0].work_runs);
    try std.testing.expectEqual(@as(usize, 0), drivers[1].events);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expectEqual(@as(usize, 2), drivers[0].work_runs);
    drivers[0].finish_after_work = 3;
    drivers[1].work = true;
    shard.refreshSchedule(1);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expect(stop.load(.acquire));
    try std.testing.expectEqual(@as(usize, 3), drivers[0].work_runs);
    try std.testing.expectEqual(@as(usize, 0), drivers[1].events);
    schedule.clearLanes();
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    try std.testing.expect(schedule.nextLane() == null);
}

test "resolver production owner progresses local work without fd deadline or new wake" {
    const allocator = std.testing.allocator;
    var observed = try wakeup.WakeupSocket.init();
    defer observed.deinit();
    var stop: std.atomic.Value(bool) = .init(false);
    var driver: Driver = .{ .stop = &stop, .observed = &observed, .work = true, .finish_after_work = 8 };
    var lane: resolver.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.api(), 1);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    const owner = try std.Thread.spawn(.{}, resolver.runtime_event_loop.run, .{resolver.runtime_event_loop.Shard{
        .allocator = allocator,
        .lanes = (&lane)[0..1],
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
    }});
    const result = awaitNotification(&observed);
    stop.store(true, .release);
    controls.controls[0].wake();
    owner.join();
    try result;
    try std.testing.expectEqual(@as(usize, 8), driver.work_runs);
    try std.testing.expectEqual(@as(usize, 0), driver.timeouts);
    try std.testing.expect(controls.controls[0].owner.nextLane() == null);
}

test "resolver schedule merges due local work and maps shard local identities to their lanes" {
    const allocator = std.testing.allocator;
    var observed = try wakeup.WakeupSocket.init();
    defer observed.deinit();
    var stop: std.atomic.Value(bool) = .init(false);
    var drivers = [_]Driver{
        .{ .stop = &stop, .observed = &observed, .work = true },
        .{ .stop = &stop, .observed = &observed, .work = true, .expired = true },
        .{ .stop = &stop, .observed = &observed, .work = true },
        .{ .stop = &stop, .observed = &observed, .work = true },
    };
    var lanes: [4]resolver.runtime_lane.RuntimeLane = undefined;
    var initialized: usize = 0;
    defer for (lanes[0..initialized]) |*lane| lane_fixture.deinit(lane);
    for (&lanes, &drivers) |*lane, *driver| {
        try lane_fixture.init(lane, allocator, driver.api(), 1);
        initialized += 1;
    }
    var controls = try RuntimeControls.init(allocator, &lanes, 2);
    defer controls.deinit();
    const schedule = &controls.controls[1].owner;
    const shard: resolver.runtime_event_loop.Shard = .{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 1,
        .shard_count = 2,
        .schedule = schedule,
    };
    shard.refreshSchedule(1);
    shard.refreshSchedule(3);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    _ = try schedule.wait(0);
    while (schedule.nextSocket()) |_| {}
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expectEqual(@as(usize, 1), drivers[1].timeouts);
    try std.testing.expectEqual(@as(usize, 0), drivers[1].events);
    try std.testing.expectEqual(@as(usize, 1), drivers[3].work_runs);
    for ([_]usize{ 0, 2 }) |index| {
        try std.testing.expectEqual(@as(usize, 0), drivers[index].events);
        try std.testing.expectEqual(@as(usize, 0), drivers[index].timeouts);
    }
}

test "resolver bounded control backlog yields to quiet controls sockets and timers and self wakes" {
    const allocator = std.testing.allocator;
    var observed = try wakeup.WakeupSocket.init();
    defer observed.deinit();
    var ready = try wakeup.WakeupSocket.init();
    defer ready.deinit();
    var stop: std.atomic.Value(bool) = .init(false);
    var drivers = [_]Driver{
        .{ .stop = &stop, .observed = &observed },
        .{ .stop = &stop, .observed = &observed },
        .{ .stop = &stop, .observed = &observed, .socket = ready.recv_sock },
        .{ .stop = &stop, .observed = &observed, .expired = true },
    };
    var lanes: [4]resolver.runtime_lane.RuntimeLane = undefined;
    var initialized: usize = 0;
    defer for (lanes[0..initialized]) |*lane| lane_fixture.deinit(lane);
    for (&lanes, &drivers) |*lane, *driver| {
        try lane_fixture.init(lane, allocator, driver.api(), 130);
        initialized += 1;
    }
    var controls = try RuntimeControls.init(allocator, &lanes, 1);
    defer controls.deinit();
    var sink: Sink = .{ .lane = &lanes[0], .stop = &stop, .observed = &observed };
    defer for (&lanes) |*lane| lane.stopOwned(error.Stopping);
    try queueRequests(&lanes[0], &sink, 130);
    try queueRequests(&lanes[1], &sink, 1);
    const schedule = &controls.controls[0].owner;
    const shard: resolver.runtime_event_loop.Shard = .{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .schedule = schedule,
    };
    for (0..lanes.len) |index| shard.refreshSchedule(index);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    ready.trigger();
    // Notification delivery is asynchronous on some hosts; wait for the datagram
    // before asserting that the scheduler observes the ready socket.
    try net.waitReadable(ready.recv_sock, 1000);
    const first = try schedule.wait(0);
    try std.testing.expect(first.control);
    try std.testing.expect(!try resolver.runtime_event_loop.dispatchReadyBatch(shard, first, &out));
    resolver.runtime_event_loop.driveScheduledShard(shard, &out);
    try std.testing.expectEqual(@as(usize, 64), drivers[0].submits);
    try std.testing.expectEqual(@as(usize, 1), drivers[1].submits);
    try std.testing.expectEqual(@as(usize, 1), drivers[2].events);
    try std.testing.expectEqual(@as(usize, 1), drivers[3].timeouts);
    try std.testing.expect(lanes[0].hasControlWork());
    try ready.drain();
    // No new producer publication: the bounded remainder must arrange its own next turn.
    for ([_]usize{ 128, 130 }) |expected| {
        const batch = try schedule.wait(0);
        try std.testing.expect(batch.control);
        try std.testing.expect(!try resolver.runtime_event_loop.dispatchReadyBatch(shard, batch, &out));
        resolver.runtime_event_loop.driveScheduledShard(shard, &out);
        try std.testing.expectEqual(expected, drivers[0].submits);
    }
    try std.testing.expect(!lanes[0].hasControlWork());
    try std.testing.expectEqual(@as(usize, 1), drivers[1].submits);
    const remaining = controls.controls[0].takeBatch();
    defer remaining.deinit();
    try std.testing.expectEqual(@as(usize, 0), remaining.items.len);
}

fn queueRequests(lane: *resolver.runtime_lane.RuntimeLane, sink: *Sink, count: usize) !void {
    for (0..count) |index| {
        if (!lane.tryReserve(count)) return error.ReservationFailed;
        errdefer lane.releaseReservation();
        _ = try lane.submit(.{
            .token = index + 1,
            .request_id = @splat('B'),
            .dns_query = &.{ 1, 2 },
            .deadline_ns = std.math.maxInt(u64),
        }, .{ .ctx = sink, .complete = Sink.complete, .drop = Sink.drop }, null);
    }
}

test "resolver bounded control dispatch observes stop before the next notified lane" {
    const allocator = std.testing.allocator;
    var observed = try wakeup.WakeupSocket.init();
    defer observed.deinit();
    var stop: std.atomic.Value(bool) = .init(false);
    var drivers = [_]Driver{
        .{ .stop = &stop, .observed = &observed, .stop_after_submits = 1 },
        .{ .stop = &stop, .observed = &observed },
    };
    var lanes: [2]resolver.runtime_lane.RuntimeLane = undefined;
    var initialized: usize = 0;
    defer for (lanes[0..initialized]) |*lane| lane_fixture.deinit(lane);
    for (&lanes, &drivers) |*lane, *driver| {
        try lane_fixture.init(lane, allocator, driver.api(), 130);
        initialized += 1;
    }
    var controls = try RuntimeControls.init(allocator, &lanes, 1);
    defer controls.deinit();
    var sink: Sink = .{ .lane = &lanes[0], .stop = &stop, .observed = &observed };
    defer for (&lanes) |*lane| lane.stopOwned(error.Stopping);
    try queueRequests(&lanes[0], &sink, 130);
    try queueRequests(&lanes[1], &sink, 1);
    const schedule = &controls.controls[0].owner;
    const shard: resolver.runtime_event_loop.Shard = .{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .schedule = schedule,
    };

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    const batch = try schedule.wait(0);
    try std.testing.expect(batch.control);
    try std.testing.expect(try resolver.runtime_event_loop.dispatchReadyBatch(shard, batch, &out));
    try std.testing.expectEqual(@as(usize, 64), drivers[0].submits);
    try std.testing.expectEqual(@as(usize, 0), drivers[1].submits);
    try std.testing.expect(lanes[0].hasControlWork());
    try std.testing.expect(lanes[1].hasControlWork());
    for (&lanes) |*lane| {
        lane.stopOwned(error.Stopping);
        try std.testing.expect(RuntimeControls.isDrained(lane));
    }
    try std.testing.expectEqual(@as(usize, 131), sink.seen);
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    try std.testing.expectEqual(error.Stopping, sink.failure.?);
}
