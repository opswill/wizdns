// Persistent resolver socket registrations and owner-controlled asynchronous retirement.
const std = @import("std");
const compat = @import("../../platform/mod.zig").compat;
const owner_loop = @import("../../runtime/owner_loop.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");
const runtime_poll = @import("runtime_poll.zig");
const retirement = @import("../../runtime/socket_retirement.zig");
const intrusive_list = @import("../../runtime/intrusive_list.zig");
const WaitMetrics = @import("../../runtime/wait_metrics.zig").WaitMetrics;

pub const Owner = struct {
    const Loop = owner_loop.OwnerLoop(compat.events.Backend, Record);
    pub const Storage = Loop.Storage;
    const Record = struct {
        object: ?owner_loop.ObjectId = null,
        lane_index: ?usize = null,
        watch: owner_loop.WatchId = undefined,
        fd: compat.socket.socket_t = undefined,
        borrowed: bool = false,
        closing: bool = false,
        socket_lane: ?usize = null,
        owner_lane: ?usize = null,
        primary: bool = false,
        auxiliary: bool = false,
        pending_flags: compat.poll.Revents = 0,
        ready_link: intrusive_list.Link(@This()) = .{},
        interest: compat.events.Interest = .{ .terminal = false },
    };
    pub const Batch = struct { control: bool = false };
    pub const SocketReady = struct { index: usize, ready: async_driver.DriverReady };
    pub const LaneReady = struct { index: usize, timer: bool, work: bool, control: bool, drive: bool };
    const Lane = struct {
        index: usize,
        object: owner_loop.ObjectId,
        deadline_ns: ?u64 = null,
        work: bool = false,
        sockets: ?async_driver.DriverFd = null,
        timer_ready: bool = false,
        work_ready: bool = false,
        retiring: usize = 0,
        control_ready: bool = false,
        drive_ready: bool = false,
        ready_link: intrusive_list.Link(@This()) = .{},
        ready_records: intrusive_list.List(Record, "ready_link") = .{},
        socket_link: intrusive_list.Link(@This()) = .{},
    };
    lanes: []Lane,
    lane_count: usize = 0,
    ready_lanes: intrusive_list.List(Lane, "ready_link") = .{},
    ready_sockets: intrusive_list.List(Lane, "socket_link") = .{},
    loop: Loop,

    /// Two observed sockets may retire while their two replacements are registered.
    pub fn socketCapacity(lanes: usize) !usize {
        return std.math.mul(usize, lanes, 4);
    }

    /// Lane identities and socket storage have independent cardinalities; sockets include retirement.
    pub fn init(allocator: std.mem.Allocator, lane_count: usize, socket_capacity: usize, metrics: ?*WaitMetrics) !Owner {
        if (lane_count == 0 or socket_capacity == 0) return error.InvalidCapacity;
        const count = std.math.cast(u32, socket_capacity) orelse return error.CapacityExceeded;
        const object_count = std.math.cast(u32, try std.math.add(usize, lane_count, socket_capacity)) orelse return error.CapacityExceeded;
        return initWithLoop(allocator, lane_count, try Loop.init(allocator, object_count, count), metrics);
    }

    pub fn initShared(allocator: std.mem.Allocator, storage: *Storage, lane_count: usize, metrics: ?*WaitMetrics) !Owner {
        if (lane_count == 0) return error.InvalidCapacity;
        return initWithLoop(allocator, lane_count, try Loop.initShared(allocator, storage), metrics);
    }

    fn initWithLoop(allocator: std.mem.Allocator, lane_count: usize, input: Loop, metrics: ?*WaitMetrics) !Owner {
        var loop = input;
        errdefer loop.deinit();
        const lanes = try allocator.alloc(Lane, lane_count);
        errdefer allocator.free(lanes);
        if (metrics) |value| loop.attachWaitMetrics(value);
        var self: Owner = .{ .loop = loop, .lanes = lanes };
        errdefer self.clearLanes();
        for (lanes, 0..) |*lane, index| {
            const object = try self.loop.createObject();
            lane.* = .{ .index = index, .object = object };
            self.loop.payloads[object.slot] = .{ .object = object, .lane_index = index };
            self.lane_count += 1;
        }
        return self;
    }

    /// Refresh only after the driver has processed the corresponding owner turn.
    pub fn refreshLane(self: *Owner, index: usize, deadline_ns: ?u64, work: bool) !void {
        std.debug.assert(index < self.lane_count);
        const lane = &self.lanes[index];
        const deadline = if (deadline_ns == std.math.maxInt(u64)) null else deadline_ns;
        if (lane.deadline_ns != deadline) {
            try self.loop.setDeadline(lane.object, deadline);
            lane.deadline_ns = deadline;
            lane.timer_ready = false;
        }
        if (lane.work != work) {
            lane.work_ready = false;
            lane.work = work;
        }
        if (!lane.timer_ready and !lane.work_ready and !lane.control_ready and !lane.drive_ready) self.unlinkLane(lane);
        if (work) try self.loop.schedule(lane.object, .{ .work = true });
    }

    /// A refresh revokes obsolete causes; new causes enter only through the next wait.
    pub fn nextLane(self: *Owner) ?LaneReady {
        const lane = self.ready_lanes.head orelse return null;
        const ready: LaneReady = .{ .index = lane.index, .timer = lane.timer_ready, .work = lane.work_ready, .control = lane.control_ready, .drive = lane.drive_ready };
        self.clearLaneReady(lane);
        if (ready.timer) lane.deadline_ns = null;
        if (ready.work) lane.work = false;
        return ready;
    }

    fn unlinkLane(self: *Owner, lane: *Lane) void {
        if (lane.ready_link.prev != null or self.ready_lanes.head == lane) self.ready_lanes.remove(lane);
    }

    fn queueLane(self: *Owner, lane: *Lane) void {
        if (lane.retiring != 0 or !(lane.timer_ready or lane.work_ready or lane.control_ready or lane.drive_ready)) return;
        if (lane.ready_link.prev == null and self.ready_lanes.head != lane) self.ready_lanes.push(lane);
    }

    pub fn blocked(self: *const Owner, index: usize) bool {
        return self.lanes[index].retiring != 0;
    }

    /// Preserve a consumed control notification or driver turn until native retirement completes.
    pub fn deferLane(self: *Owner, index: usize, control: bool, drive: bool) void {
        const lane = &self.lanes[index];
        std.debug.assert(lane.retiring != 0);
        lane.control_ready = lane.control_ready or control;
        lane.drive_ready = lane.drive_ready or drive;
    }

    fn clearLaneReady(self: *Owner, lane: *Lane) void {
        self.unlinkLane(lane);
        lane.control_ready = false;
        lane.drive_ready = false;
        lane.timer_ready = false;
        lane.work_ready = false;
    }

    /// Cancel queued work/deadlines before releasing scheduling identities.
    pub fn clearLanes(self: *Owner) void {
        for (self.lanes[0..self.lane_count], 0..) |*lane, index| {
            self.refreshSockets(index, null, false) catch compat.process.terminateFailure();
            self.clearLaneReady(lane);
            std.debug.assert(lane.ready_records.len == 0);
            self.loop.payloads[lane.object.slot] = .{};
            self.loop.releaseObject(lane.object) catch compat.process.terminateFailure();
        }
        self.lane_count = 0;
    }

    pub fn sink(self: *Owner) retirement.Sink {
        return .{ .context = self, .retire_fn = retire };
    }

    /// Before an immediate drive turn, only refresh if socket fd identities changed;
    /// interest-only changes are applied once by the post-drive refreshSchedule.
    pub fn refreshSocketsIfFdChanged(self: *Owner, index: usize, sockets: ?async_driver.DriverFd, borrowed: bool) !void {
        std.debug.assert(index < self.lane_count);
        const old = self.lanes[index].sockets;
        const same_fds = if (old == null and sockets == null)
            true
        else if (old != null and sockets != null)
            old.?.fd == sockets.?.fd and old.?.read_watch_fd == sockets.?.read_watch_fd
        else
            false;
        if (same_fds) return;
        try self.refreshSockets(index, sockets, borrowed);
    }

    /// Persist socket roles after a driver turn; retirement remains the driver's responsibility.
    pub fn refreshSockets(self: *Owner, index: usize, sockets: ?async_driver.DriverFd, borrowed: bool) !void {
        std.debug.assert(index < self.lane_count);
        const lane = &self.lanes[index];
        if (std.meta.eql(lane.sockets, sockets)) return;
        if (lane.sockets) |old| {
            const old_fds = [_]?compat.socket.socket_t{ old.fd, old.read_watch_fd };
            for (old_fds) |maybe_fd| {
                const fd = maybe_fd orelse continue;
                if (sockets) |current| if (fd == current.fd or fd == current.read_watch_fd) continue;
                const object = self.loop.objectForSocket(fd) orelse continue;
                const record = &self.loop.payloads[object.slot];
                if (record.socket_lane != index) continue;
                if (!record.closing) try self.loop.setInterest(record.watch, .{ .terminal = false });
                self.clearSocketReady(record);
                record.socket_lane = null;
                record.interest = .{ .terminal = false };
            }
        }
        if (sockets) |current| {
            try self.bindSocket(index, current.fd, .{ .read = current.interest.read or current.fd == current.read_watch_fd, .write = current.interest.write }, true, current.fd == current.read_watch_fd, borrowed);
            if (current.read_watch_fd) |fd| if (fd != current.fd) {
                try self.bindSocket(index, fd, .{ .read = true }, false, true, borrowed);
            };
        }
        lane.sockets = sockets;
    }

    fn bindSocket(self: *Owner, index: usize, fd: compat.socket.socket_t, interest: compat.events.Interest, primary: bool, auxiliary: bool, borrowed: bool) !void {
        const record = if (self.loop.objectForSocket(fd)) |object| &self.loop.payloads[object.slot] else try self.adopt(fd, borrowed);
        if (record.closing) return error.SocketClosing;
        if (record.borrowed != borrowed or (record.owner_lane != null and record.owner_lane != index)) return error.DuplicateSocket;
        if (record.socket_lane == index and record.primary == primary and record.auxiliary == auxiliary and std.meta.eql(record.interest, interest)) return;
        try self.loop.setInterest(record.watch, interest);
        self.clearSocketReady(record);
        record.socket_lane = index;
        record.owner_lane = index;
        record.primary = primary;
        record.auxiliary = auxiliary;
        record.interest = interest;
    }

    /// Consume the current lane's causes after control mutations have revoked changed sockets.
    pub fn takeSocket(self: *Owner, index: usize) ?async_driver.DriverReady {
        const lane = &self.lanes[index];
        if (lane.retiring != 0 or lane.ready_records.len == 0) return null;
        const current = lane.sockets.?;
        var merged: async_driver.DriverReady = .{};
        while (lane.ready_records.head) |record| {
            std.debug.assert(!record.closing and record.socket_lane == index);
            const flags = record.pending_flags;
            self.clearSocketReady(record);
            const ready = runtime_poll.driverReady(current, record.fd, flags) orelse continue;
            merged.readable = merged.readable or ready.readable;
            merged.writable = merged.writable or ready.writable;
            merged.terminal = merged.terminal or ready.terminal;
            merged.auxiliary = merged.auxiliary or ready.auxiliary;
        }
        return if (merged.hasAny()) merged else null;
    }

    fn clearSocketReady(self: *Owner, record: *Record) void {
        if (record.pending_flags == 0) return;
        const lane = &self.lanes[record.socket_lane.?];
        record.pending_flags = 0;
        lane.ready_records.remove(record);
        if (lane.ready_records.len == 0 and lane.retiring == 0) self.ready_sockets.remove(lane);
    }

    pub fn nextSocket(self: *Owner) ?SocketReady {
        while (self.ready_sockets.head) |lane| {
            if (self.takeSocket(lane.index)) |ready| return .{ .index = lane.index, .ready = ready };
        }
        return null;
    }

    fn adopt(self: *Owner, fd: compat.socket.socket_t, borrowed: bool) !*Record {
        const object = try self.loop.createObject();
        errdefer self.loop.releaseObject(object) catch compat.process.terminateFailure();
        const watch = try self.loop.adoptSocket(object, fd);
        const record = &self.loop.payloads[object.slot];
        record.* = .{ .object = object, .watch = watch, .fd = fd, .borrowed = borrowed };
        return record;
    }

    fn retire(context: *anyopaque, fd: compat.socket.socket_t) bool {
        const self: *Owner = @ptrCast(@alignCast(context));
        const object = self.loop.objectForSocket(fd) orelse return false;
        const record = &self.loop.payloads[object.slot];
        // Borrowed sockets remain owned by their external drivers.
        if (record.borrowed) compat.process.terminateFailure();
        if (!record.closing) {
            self.loop.closeSocket(record.watch) catch compat.process.terminateFailure();
            self.clearSocketReady(record);
            record.closing = true;
            record.socket_lane = null;
            if (record.owner_lane) |index| if (index < self.lane_count) {
                const lane = &self.lanes[index];
                if (lane.retiring == 0) {
                    self.unlinkLane(lane);
                    if (lane.ready_records.len != 0) self.ready_sockets.remove(lane);
                }
                lane.retiring += 1;
            };
        }
        return true;
    }

    /// Collect a bounded native batch without rebuilding the registered wait set.
    pub fn wait(self: *Owner, timeout_ms: i32) !Batch {
        std.debug.assert(self.ready_lanes.len == 0);
        std.debug.assert(self.ready_sockets.len == 0);
        const woke = try self.loop.wait(timeout_ms);
        try self.collect();
        return .{ .control = woke };
    }

    fn collect(self: *Owner) !void {
        while (self.loop.nextReady()) |ready| {
            const record = &self.loop.payloads[ready.id.slot];
            std.debug.assert(record.object != null and std.meta.eql(record.object.?, ready.id));
            if (record.lane_index) |index| {
                const lane = &self.lanes[index];
                lane.timer_ready = lane.timer_ready or (ready.reasons.timer and lane.deadline_ns != null);
                lane.work_ready = lane.work_ready or (ready.reasons.work and lane.work);
                self.queueLane(lane);
                continue;
            }
            var flags: compat.poll.Revents = 0;
            // Borrowed drivers receive actual socket readiness, not synthetic work.
            if (ready.reasons.work and !record.borrowed) {
                if (record.interest.read) flags |= compat.poll.POLL.IN;
                if (record.interest.write) flags |= compat.poll.POLL.OUT;
            }
            var retired = false;
            while (try self.loop.nextWatchEvent(ready.id)) |event| {
                std.debug.assert(std.meta.eql(event.id, record.watch));
                switch (event.result) {
                    .closed, .detached => retired = true,
                    .ready => |observed| {
                        if (observed.read) flags |= compat.poll.POLL.IN;
                        if (observed.write) flags |= compat.poll.POLL.OUT;
                        if (observed.terminal) flags |= compat.poll.POLL.HUP;
                        if (observed.failed) flags |= compat.poll.POLL.ERR;
                    },
                }
            }
            if (retired) {
                if (record.closing) if (record.owner_lane) |index| if (index < self.lane_count) {
                    const lane = &self.lanes[index];
                    std.debug.assert(lane.retiring != 0);
                    lane.retiring -= 1;
                    if (lane.retiring == 0) {
                        self.queueLane(lane);
                        if (lane.ready_records.len != 0) self.ready_sockets.push(lane);
                    }
                };
                record.* = .{};
                try self.loop.releaseObject(ready.id);
            } else if (!record.closing and flags != 0) {
                if (record.socket_lane) |index| {
                    const lane = &self.lanes[index];
                    if (record.pending_flags == 0) {
                        if (lane.ready_records.len == 0 and lane.retiring == 0) self.ready_sockets.push(lane);
                        lane.ready_records.push(record);
                    }
                    record.pending_flags |= flags;
                }
            }
        }
    }

    /// Owner thread only. Preserve backend wake storage for publishers until their gate drains.
    pub fn drain(self: *Owner, return_active: bool) void {
        self.clearLanes();
        for (self.loop.payloads, 0..) |*record, slot| {
            if (self.loop.objectForSlot(slot) == null) continue;
            record.socket_lane = null;
            if (record.object == null or record.lane_index != null or record.closing) continue;
            if (record.borrowed or return_active) {
                self.loop.detachSocket(record.watch) catch compat.process.terminateFailure();
            } else self.loop.closeSocket(record.watch) catch compat.process.terminateFailure();
            record.closing = true;
        }
        while (self.loop.watch_count != 0) {
            _ = self.loop.wait(-1) catch compat.process.terminateFailure();
            self.collect() catch compat.process.terminateFailure();
        }
    }

    /// Drivers and publishers have stopped; borrowed socket owners remain alive.
    pub fn deinit(self: *Owner, allocator: std.mem.Allocator) void {
        self.finish(allocator, false);
    }

    /// Return still-live sockets to externally owned drivers after native detachment.
    pub fn finish(self: *Owner, allocator: std.mem.Allocator, return_active: bool) void {
        self.drain(return_active);
        self.loop.deinit();
        allocator.free(self.lanes);
        self.* = undefined;
    }
};
