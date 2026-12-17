// upstream/resolver/runtime_event_loop.zig - owner loop for resolver runtime lanes

const std = @import("std");
const platform = @import("../../platform/mod.zig");
const BackendDiagnostics = @import("../../observability/event_backend.zig").Tracker;
const logger = @import("../../observability/logger.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");
const driver_pool = @import("driver_pool.zig");
const runtime_lane = @import("runtime_lane.zig");
const runtime_poll = @import("runtime_poll.zig");
const stop_source = @import("../../runtime/stop_source.zig");
const Control = @import("runtime_control.zig").Control;
const SocketOwner = @import("socket_owner.zig").Owner;

const compat = platform.compat;
const compat_poll = platform.compat.poll;
const compat_signal = platform.compat.signal;
const compat_time = platform.compat.time;

const RuntimeLane = runtime_lane.RuntimeLane;
const SCOPE = "upstream.runtime_event_loop";

pub const Startup = struct {
    mutex: std.Io.Mutex = .init,
    // Protected by mutex; spawn commitment is independent from a later stop request.
    committed: bool = false,
};

pub const Shard = struct {
    allocator: std.mem.Allocator,
    lanes: []RuntimeLane,
    stop: *std.atomic.Value(bool),
    shard_index: usize,
    shard_count: usize,
    startup: ?*Startup = null,
    process_stop: ?*stop_source.Source = null,
    owns_drivers: bool = false,
    schedule: ?*SocketOwner = null,
    wait_metrics: ?*@import("../../runtime/wait_metrics.zig").WaitMetrics = null,

    fn stopReason(self: Shard) ?anyerror {
        if (self.process_stop) |source| {
            if (source.isStopped()) return error.Interrupted;
        }
        return if (self.stop.load(.seq_cst)) error.Stopping else null;
    }

    /// Owner only: revoke stale native causes before combining control and I/O.
    fn refreshSockets(self: Shard, lane_index: usize, fd_change_only: bool) void {
        const lane = &self.lanes[lane_index];
        const schedule = self.schedule orelse return;
        const first = if (self.shard_count <= 1) 0 else self.shard_index;
        const local = (lane_index - first) / @max(self.shard_count, 1);
        const fd_info = lane.driver.pollFd();
        const borrowed = lane.driver.vtable.bind_retirement == null;
        if (fd_info != null and self.owns_drivers and borrowed) compat.process.terminateFailure();
        const result = if (fd_change_only)
            schedule.refreshSocketsIfFdChanged(local, fd_info, borrowed)
        else
            schedule.refreshSockets(local, fd_info, borrowed);
        result catch compat.process.terminateFailure();
    }

    /// Owner only, after each driver turn; storage is reserved for every shard lane.
    pub fn refreshSchedule(self: Shard, lane_index: usize) void {
        self.refreshSockets(lane_index, false);
        const schedule = self.schedule orelse return;
        const lane = &self.lanes[lane_index];
        const first = if (self.shard_count <= 1) 0 else self.shard_index;
        const local = (lane_index - first) / @max(self.shard_count, 1);
        schedule.refreshLane(local, lane.driver.nextDeadlineNs(), lane.driver.hasWork()) catch compat.process.terminateFailure();
    }
};

fn stopOwnedShard(shard: Shard, err: anyerror) void {
    if (shard.schedule) |schedule| schedule.clearLanes();
    var it = ShardLaneIterator.init(shard);
    while (it.next()) |entry| {
        const lane = entry.lane;
        lane.stopOwned(err);
    }
}

fn stopFailedShard(shard: Shard, err: anyerror) void {
    logger.err(SCOPE, "resolver owner loop 失败，停止服务: shard={d} error={s}", .{ shard.shard_index, @errorName(err) });
    compat_signal.requestFailure();
    stopOwnedShard(shard, err);
}

fn probeReadyDriverFd(fd_info: async_driver.DriverFd) !?async_driver.DriverReady {
    var pfds = [_]compat_poll.pollfd{
        .{ .fd = fd_info.fd, .events = runtime_poll.pollEventsFromDriverFd(fd_info), .revents = 0 },
        .{ .fd = fd_info.read_watch_fd orelse compat_poll.INVALID_FD, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
    };
    const count: usize = if (fd_info.read_watch_fd != null) 2 else 1;
    const ready_count = compat_poll.poll(pfds[0..count], 0) catch |err| {
        if (err == error.Interrupted) return null;
        return err;
    };
    if (ready_count == 0) return null;
    return runtime_poll.driverReadyBatch(fd_info, pfds[0..count]);
}

pub fn driveExpiredLaneReadyAware(
    lane: *RuntimeLane,
    now_ns: u64,
    allocator: std.mem.Allocator,
    out: *std.ArrayList(async_driver.QueryResponse),
) !void {
    if (lane.driver.pollFd()) |fd_info| {
        if (try probeReadyDriverFd(fd_info)) |ready| {
            return lane.driveOwned(now_ns, ready, allocator, out);
        }
    }
    return lane.driveOwned(now_ns, .{}, allocator, out);
}

/// Merge control and native readiness into one driver turn. Refresh registrations
/// after submission/cancellation so replaced sockets cannot inherit stale causes.
/// Observed process stop takes priority over the next lane dispatch.
pub fn dispatchReadyBatch(
    shard: Shard,
    batch: SocketOwner.Batch,
    out: *std.ArrayList(async_driver.QueryResponse),
) !bool {
    if (shard.stopReason() != null) return true;

    const shard_start = if (shard.shard_count <= 1) 0 else shard.shard_index;
    const shard_step = @max(shard.shard_count, 1);
    const schedule = shard.schedule orelse return error.MissingRuntimeControl;
    if (batch.control) {
        if (shard_start >= shard.lanes.len) return error.MissingRuntimeControl;
        const control = shard.lanes[shard_start].control orelse return error.MissingRuntimeControl;
        const notified = control.takeBatch();
        defer notified.deinit();
        for (notified.items) |local| {
            if (shard.stopReason() != null) return true;
            const lane_index = shard_start + local * shard_step;
            _ = dispatchControl(shard, lane_index, local, out);
            if (shard.stopReason() != null) return true;
        }
    }

    while (schedule.nextSocket()) |event| {
        if (shard.stopReason() != null) return true;
        const lane_index = shard_start + event.index * shard_step;
        const lane = &shard.lanes[lane_index];
        defer shard.refreshSchedule(lane_index);
        lane.driveOwned(compat_time.monotonicNs(), event.ready, shard.allocator, out) catch |err| lane.failActive(err);
    }
    return false;
}

fn dispatchControl(shard: Shard, index: usize, local: usize, out: *std.ArrayList(async_driver.QueryResponse)) bool {
    const schedule = shard.schedule.?;
    if (schedule.blocked(local)) {
        schedule.deferLane(local, true, false);
        return false;
    }
    const lane = &shard.lanes[index];
    const needs_drive = lane.drainControlQueues(shard.allocator);
    if (shard.stopReason() != null) return false;
    shard.refreshSockets(index, true);
    var drove = false;
    if (schedule.blocked(local)) {
        schedule.deferLane(local, false, needs_drive);
    } else {
        const ready = schedule.takeSocket(local);
        if (needs_drive or ready != null) {
            lane.driveOwned(compat_time.monotonicNs(), ready orelse .{}, shard.allocator, out) catch |err| lane.failActive(err);
            drove = true;
        }
    }
    shard.refreshSchedule(index);
    return drove;
}

/// Consume a fixed native schedule batch. I/O/control refreshes revoke obsolete reasons.
/// A lane that schedules more work yields through wait before its next dispatch.
pub fn driveScheduledShard(shard: Shard, out: *std.ArrayList(async_driver.QueryResponse)) void {
    const schedule = shard.schedule orelse return;
    const first = if (shard.shard_count <= 1) 0 else shard.shard_index;
    while (schedule.nextLane()) |ready| {
        if (shard.stopReason() != null) continue;
        const index = first + ready.index * @max(shard.shard_count, 1);
        const lane = &shard.lanes[index];
        if (ready.control and dispatchControl(shard, index, ready.index, out)) continue;
        if (shard.stopReason() != null) continue;
        if (schedule.blocked(ready.index)) {
            schedule.deferLane(ready.index, false, ready.timer or ready.work or ready.drive);
            continue;
        }
        const now = compat_time.monotonicNs();
        const deadline = if (ready.timer or ready.drive) lane.driver.nextDeadlineNs() else null;
        if (deadline != null and deadline.? <= now) {
            driveExpiredLaneReadyAware(lane, now, shard.allocator, out) catch |err| lane.failActive(err);
        } else if (ready.drive or (ready.work and lane.driver.hasWork())) {
            lane.driveOwned(now, .{}, shard.allocator, out) catch |err| lane.failActive(err);
        }
        shard.refreshSchedule(index);
    }
}

const ShardLane = struct {
    idx: usize,
    lane: *RuntimeLane,
};

const ShardLaneIterator = struct {
    lanes: []RuntimeLane,
    idx: usize,
    step: usize,

    fn init(shard: Shard) ShardLaneIterator {
        if (shard.shard_count <= 1) {
            return .{ .lanes = shard.lanes, .idx = 0, .step = 1 };
        }
        return .{ .lanes = shard.lanes, .idx = shard.shard_index, .step = shard.shard_count };
    }

    fn next(self: *ShardLaneIterator) ?ShardLane {
        if (self.idx >= self.lanes.len) return null;
        const idx = self.idx;
        self.idx += self.step;
        return .{ .idx = idx, .lane = &self.lanes[idx] };
    }
};

fn wakeForStop(context: *anyopaque) void {
    const control: *Control = @ptrCast(@alignCast(context));
    control.wake();
}

pub fn run(input: Shard) void {
    var shard = input;
    if (shard.startup) |startup| {
        startup.mutex.lockUncancelable(std.Options.debug_io);
        const committed = startup.committed;
        startup.mutex.unlock(std.Options.debug_io);
        // Only spawn rollback skips ownership. Committed owners must drain even
        // when shutdown arrives before they first pass the startup barrier.
        if (!committed) return;
    }
    var socket_owner: ?*SocketOwner = null;
    defer if (socket_owner) |owner| {
        owner.drain(!shard.owns_drivers);
        if (!shard.owns_drivers) {
            var it = ShardLaneIterator.init(shard);
            while (it.next()) |entry| {
                if (entry.lane.driver.vtable.bind_retirement != null)
                    entry.lane.driver.bindRetirement(null) catch compat.process.terminateFailure();
            }
        }
    };
    defer if (shard.owns_drivers) {
        var retire_it = ShardLaneIterator.init(shard);
        while (retire_it.next()) |entry| entry.lane.retireDriver();
    };

    var out = std.ArrayList(async_driver.QueryResponse).empty;
    defer {
        driver_pool.releaseResponses(&out);
        out.deinit(shard.allocator);
    }

    const shard_start = if (shard.shard_count <= 1) 0 else shard.shard_index;
    const control = if (shard_start < shard.lanes.len) shard.lanes[shard_start].control else null;
    const control_source = control orelse {
        stopFailedShard(shard, error.MissingRuntimeControl);
        return;
    };
    const owner = &control_source.owner;
    var diagnostics: BackendDiagnostics = .{};
    _ = diagnostics.report(SCOPE, "resolver", shard.shard_index, owner.loop.backend.info());
    defer _ = diagnostics.report(SCOPE, "resolver", shard.shard_index, owner.loop.backend.info());
    socket_owner = owner;
    shard.schedule = owner;
    if (shard.wait_metrics) |metrics| owner.loop.attachWaitMetrics(metrics);
    var subscription: stop_source.Subscription = .{};
    if (shard.process_stop) |source| source.subscribe(&subscription, control_source, wakeForStop);
    defer if (shard.process_stop) |source| source.unsubscribe(&subscription);
    {
        var bind_it = ShardLaneIterator.init(shard);
        while (bind_it.next()) |entry| {
            // Drivers without sockets need no close contract; a socket-bearing driver
            // must support retirement before it can join this owner.
            if (entry.lane.driver.vtable.bind_retirement != null) {
                entry.lane.driver.bindRetirement(owner.sink()) catch compat.process.terminateFailure();
            }
        }
    }

    var initial_it = ShardLaneIterator.init(shard);
    while (initial_it.next()) |entry| shard.refreshSchedule(entry.idx);

    while (true) {
        if (shard.stopReason()) |reason| {
            stopOwnedShard(shard, reason);
            return;
        }

        driveScheduledShard(shard, &out);
        if (shard.stopReason()) |reason| {
            stopOwnedShard(shard, reason);
            return;
        }

        _ = diagnostics.report(SCOPE, "resolver", shard.shard_index, owner.loop.backend.info());
        const batch = owner.wait(-1) catch |err| {
            logger.err(SCOPE, "resolver native wait failed: error={s}", .{@errorName(err)});
            compat.process.terminateFailure();
        };

        _ = diagnostics.report(SCOPE, "resolver", shard.shard_index, owner.loop.backend.info());
        const stopped = dispatchReadyBatch(shard, batch, &out) catch |err| {
            stopFailedShard(shard, err);
            return;
        };
        if (stopped) {
            stopOwnedShard(shard, shard.stopReason() orelse error.Interrupted);
            return;
        }
    }
}
