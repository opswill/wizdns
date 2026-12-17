// Resolver lanes yield through native retirement before replacing another observed socket generation.
const std = @import("std");
const wizdns = @import("wizdns");
const resolver = wizdns.internals.upstream.resolver;
const async_driver = wizdns.internals.outbound.dns_client.async_driver;
const compat = wizdns.platform.compat;
const Owner = resolver.socket_owner.Owner;
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;
const lane_fixture = @import("../../../support/upstream/runtime_lane.zig");
const RuntimeControls = @import("../../../support/upstream/runtime_controls.zig").RuntimeControls;

fn observe(owner: *Owner, index: usize, peers: *[2]compat.socket.socket_t) !async_driver.DriverFd {
    const first = try TcpPair.init();
    errdefer {
        if (owner.loop.objectForSocket(first.local) == null) compat.socket.close(first.local);
        compat.socket.close(first.peer);
    }
    const second = try TcpPair.init();
    errdefer {
        if (owner.loop.objectForSocket(second.local) == null) compat.socket.close(second.local);
        compat.socket.close(second.peer);
    }
    const sockets: async_driver.DriverFd = .{ .fd = first.local, .read_watch_fd = second.local, .interest = .{ .read = true } };
    try owner.refreshSockets(index, sockets, false);
    peers.* = .{ first.peer, second.peer };
    return sockets;
}

test "resolver retirement: blocked lane retains control timer work and new socket causes while another lane runs" {
    var owner = try Owner.init(std.testing.allocator, 2, try Owner.socketCapacity(2), null);
    defer owner.deinit(std.testing.allocator);
    var old_peers: [2]compat.socket.socket_t = undefined;
    const old = try observe(&owner, 0, &old_peers);
    defer for (old_peers) |fd| compat.socket.close(fd);
    try owner.refreshSockets(0, null, false);
    try std.testing.expectError(error.DuplicateSocket, owner.refreshSockets(1, old, false));
    try owner.refreshSockets(0, old, false);
    try owner.refreshLane(0, 0, true);
    try owner.refreshLane(1, 0, true);
    _ = try owner.wait(0);
    try std.testing.expectEqual(2, owner.ready_lanes.len);
    const sink = owner.sink();
    try std.testing.expect(sink.retire_fn(sink.context, old.fd));
    try std.testing.expect(sink.retire_fn(sink.context, old.read_watch_fd.?));
    try std.testing.expect(sink.retire_fn(sink.context, old.fd));
    try std.testing.expectEqual(2, owner.lanes[0].retiring);
    try std.testing.expect(owner.blocked(0));
    try std.testing.expect(!owner.blocked(1));
    try std.testing.expectEqual(1, owner.ready_lanes.len);
    const other = owner.nextLane() orelse return error.MissingOtherLane;
    try std.testing.expectEqual(1, other.index);
    try std.testing.expect(other.timer and other.work);
    var new_peers: [2]compat.socket.socket_t = undefined;
    _ = try observe(&owner, 0, &new_peers);
    defer for (new_peers) |fd| compat.socket.close(fd);
    owner.deferLane(0, true, false);
    owner.deferLane(0, false, true);
    owner.deferLane(0, true, true);
    try std.testing.expect(owner.nextSocket() == null);
    try std.testing.expect(owner.takeSocket(0) == null);
    try std.testing.expect(owner.nextLane() == null);
    try std.testing.expectEqual(4, owner.loop.watch_count);
    for (0..8) |_| {
        _ = try owner.wait(0);
        if (!owner.blocked(0)) break;
    }
    try std.testing.expect(!owner.blocked(0));
    try std.testing.expectEqual(2, owner.loop.watch_count);
    const resumed = owner.nextLane() orelse return error.MissingResumedLane;
    try std.testing.expectEqual(0, resumed.index);
    try std.testing.expect(resumed.control and resumed.drive and resumed.timer and resumed.work);
    try std.testing.expect(owner.nextLane() == null);
    const ready = owner.nextSocket() orelse return error.MissingNewSocketCause;
    try std.testing.expectEqual(0, ready.index);
    try std.testing.expect(ready.ready.readable);
    try std.testing.expect(owner.nextSocket() == null);
}

const Churn = struct {
    owner: ?*Owner = null,
    index: usize,
    sockets: ?async_driver.DriverFd = null,
    peers: [2]compat.socket.socket_t = undefined,
    steps: usize = 0,
    events: usize = 0,
    submits: usize = 0,
    cancels: usize = 0,
    failure: ?anyerror = null,
    const rounds = 8;

    fn api(self: *@This()) async_driver.AsyncDriver {
        return .{ .ptr = self, .vtable = &.{
            .submit = submit,
            .cancel = cancel,
            .poll_fd = fd,
            .has_work = work,
            .next_deadline_ns = deadline,
            .on_event = event,
            .on_timeout = eventTimeout,
            .metrics = metrics,
            .deinit = deinit,
            .bind_retirement = bind,
        } };
    }
    fn cast(ptr: *anyopaque) *@This() {
        return @ptrCast(@alignCast(ptr));
    }
    fn submit(ptr: *anyopaque, _: async_driver.QueryRequest, _: std.mem.Allocator) !void {
        cast(ptr).submits += 1;
    }
    fn cancel(ptr: *anyopaque, _: u64) void {
        cast(ptr).cancels += 1;
    }
    fn fd(ptr: *anyopaque) ?async_driver.DriverFd {
        return cast(ptr).sockets;
    }
    fn work(ptr: *anyopaque) bool {
        return cast(ptr).steps < rounds;
    }
    fn deadline(_: *anyopaque) ?u64 {
        return null;
    }
    fn bind(_: *anyopaque, _: @FieldType(wizdns.internals.outbound.dns_client.protocol.ProtocolConfig, "socket_retirement")) void {}
    fn metrics(_: *anyopaque) async_driver.DriverMetricsSnapshot {
        return .{};
    }
    fn deinit(_: *anyopaque) void {}
    fn eventTimeout(ptr: *anyopaque, now: u64, a: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        return event(ptr, now, .{}, a, out);
    }
    fn event(ptr: *anyopaque, _: u64, _: async_driver.DriverReady, _: std.mem.Allocator, _: *std.ArrayList(async_driver.QueryResponse)) !void {
        const self = cast(ptr);
        self.events += 1;
        if (self.owner.?.blocked(self.index)) {
            self.failure = error.DriveBeforeRetirement;
            return error.DriveBeforeRetirement;
        }
        if (self.steps == rounds) return;
        self.advance() catch |err| {
            self.failure = err;
            return err;
        };
    }
    fn advance(self: *@This()) !void {
        const owner = self.owner.?;
        try std.testing.expect(!owner.blocked(self.index));
        try std.testing.expect(self.steps < rounds);
        if (self.sockets) |old| {
            const sink = owner.sink();
            try std.testing.expect(sink.retire_fn(sink.context, old.fd));
            try std.testing.expect(sink.retire_fn(sink.context, old.read_watch_fd.?));
            for (self.peers) |peer| compat.socket.close(peer);
            self.sockets = null;
        }
        self.steps += 1;
        if (self.steps == rounds) return;
        const first = try TcpPair.init();
        errdefer first.deinit();
        const second = try TcpPair.init();
        self.peers = .{ first.peer, second.peer };
        self.sockets = .{ .fd = first.local, .read_watch_fd = second.local, .interest = .{ .read = true } };
    }
    fn close(self: *@This()) void {
        if (self.sockets != null) for (self.peers) |peer| compat.socket.close(peer);
    }
};

test "resolver retirement: repeated multi-batch connection churn stays within four shared watch slots per lane" {
    const count = 129;
    const a = std.testing.allocator;
    var drivers: [count]Churn = undefined;
    var lanes: [count]resolver.runtime_lane.RuntimeLane = undefined;
    var initialized: usize = 0;
    defer for (lanes[0..initialized], drivers[0..initialized]) |*lane, *driver| {
        lane_fixture.deinit(lane);
        driver.close();
    };
    for (&lanes, &drivers, 0..) |*lane, *driver, index| {
        driver.* = .{ .index = index };
        try lane_fixture.init(lane, a, driver.api(), 1);
        initialized += 1;
    }
    var controls = try RuntimeControls.init(a, &lanes, 1);
    defer controls.deinit();
    const owner = &controls.controls[0].owner;
    const socket_capacity = try Owner.socketCapacity(count);
    try std.testing.expectEqual(count + socket_capacity, owner.loop.objects.len);
    try std.testing.expectEqual(socket_capacity, owner.loop.watches.len);
    var stop: std.atomic.Value(bool) = .init(false);
    const shard: resolver.runtime_event_loop.Shard = .{
        .allocator = a,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .schedule = owner,
    };
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    for (&drivers, 0..) |*driver, index| {
        driver.owner = owner;
        shard.refreshSchedule(index);
    }
    var finished = false;
    for (0..count * Churn.rounds * 4) |_| {
        resolver.runtime_event_loop.driveScheduledShard(shard, &out);
        const batch = try owner.wait(0);
        try std.testing.expect(!try resolver.runtime_event_loop.dispatchReadyBatch(shard, batch, &out));
        var complete: usize = 0;
        for (drivers) |driver| {
            if (driver.failure) |err| return err;
            if (driver.steps == Churn.rounds) complete += 1;
        }
        try std.testing.expect(owner.loop.watch_count <= socket_capacity);
        try std.testing.expect(owner.loop.object_count <= count + socket_capacity);
        if (complete == count and owner.loop.watch_count == 0) {
            finished = true;
            break;
        }
    }
    try std.testing.expect(finished);
    for (drivers) |driver| try std.testing.expectEqual(Churn.rounds, driver.events);
    try std.testing.expectEqual(0, out.items.len);
}

test "resolver retirement: deferred control preserves cancellation and resumes queued submit once" {
    const Sink = struct {
        drops: usize = 0,
        completions: usize = 0,
        fn drop(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.drops += 1;
        }
        fn complete(ptr: *anyopaque, response: async_driver.QueryResponse) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var body = response.body;
            body.deinit();
            self.completions += 1;
        }
    };
    const a = std.testing.allocator;
    var driver: Churn = .{ .index = 0, .steps = Churn.rounds - 1 };
    var lanes: [1]resolver.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lanes[0], a, driver.api(), 2);
    defer lane_fixture.deinit(&lanes[0]);
    var controls = try RuntimeControls.init(a, &lanes, 1);
    defer controls.deinit();
    const owner = &controls.controls[0].owner;
    driver.owner = owner;
    driver.sockets = try observe(owner, 0, &driver.peers);
    defer driver.close();
    const old = driver.sockets.?;
    const retirement = owner.sink();
    try std.testing.expect(retirement.retire_fn(retirement.context, old.fd));
    try std.testing.expect(retirement.retire_fn(retirement.context, old.read_watch_fd.?));
    for (driver.peers) |peer| compat.socket.close(peer);
    driver.sockets = null;
    var sink: Sink = .{};
    defer lanes[0].stopOwned(error.Stopping);
    for (1..3) |token| {
        try std.testing.expect(lanes[0].tryReserve(2));
        _ = try lanes[0].submit(.{ .token = token, .request_id = @splat('R'), .dns_query = &.{ 1, 2 }, .deadline_ns = std.math.maxInt(u64) }, .{ .ctx = &sink, .complete = Sink.complete, .drop = Sink.drop }, null);
    }
    lanes[0].cancel(1);
    var stop: std.atomic.Value(bool) = .init(false);
    const shard: resolver.runtime_event_loop.Shard = .{
        .allocator = a,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .schedule = owner,
    };
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    try std.testing.expect(!try resolver.runtime_event_loop.dispatchReadyBatch(shard, .{ .control = true }, &out));
    try std.testing.expect(owner.blocked(0));
    try std.testing.expectEqual(0, driver.submits);
    try std.testing.expectEqual(0, sink.drops);
    owner.deferLane(0, false, true);
    for (0..8) |_| {
        const batch = try owner.wait(0);
        try std.testing.expect(!try resolver.runtime_event_loop.dispatchReadyBatch(shard, batch, &out));
        resolver.runtime_event_loop.driveScheduledShard(shard, &out);
        if (!owner.blocked(0)) break;
    }
    try std.testing.expect(!owner.blocked(0));
    try std.testing.expectEqual(1, driver.submits);
    try std.testing.expectEqual(1, driver.cancels);
    try std.testing.expectEqual(1, sink.drops);
    try std.testing.expectEqual(Churn.rounds, driver.steps);
    try std.testing.expectEqual(1, driver.events);
    try std.testing.expect(owner.nextLane() == null);
    lanes[0].cancel(2);
    try std.testing.expect(!try resolver.runtime_event_loop.dispatchReadyBatch(shard, .{ .control = true }, &out));
    try std.testing.expectEqual(2, driver.cancels);
    try std.testing.expectEqual(2, driver.events);
    try std.testing.expect(driver.failure == null);
    try std.testing.expectEqual(2, sink.drops);
    try std.testing.expectEqual(0, lanes[0].inflight());
}

test "resolver retirement: physical socket and object pools stay shared when only worker topology changes" {
    const a = std.testing.allocator;
    const planning = wizdns.internals.app.upstream_plan;
    for ([_]usize{ 1, 4, 8 }) |workers| {
        var plan = try planning.create("physical-topology", "tcp", "127.0.0.1", 53, null, null, null, 1000, 32);
        plan.workers = workers;
        var instance = try wizdns.upstream.ProtocolResolver.init(std.testing.io, "physical-topology", a, plan);
        defer instance.deinit();
        try instance.ensureRuntime();
        try std.testing.expectEqual(8, instance.runtime_lanes.len);
        try std.testing.expectEqual(workers, instance.runtime_controls.len);
        const first = &instance.runtime_controls[0].owner;
        try std.testing.expectEqual(32, first.loop.watches.len);
        try std.testing.expectEqual(40, first.loop.objects.len);
        for (instance.runtime_controls) |*control| {
            try std.testing.expect(first.loop.watches.ptr == control.owner.loop.watches.ptr);
            try std.testing.expect(first.loop.objects.ptr == control.owner.loop.objects.ptr);
            try std.testing.expectEqual(8 / workers, control.owner.lanes.len);
        }
    }
}
