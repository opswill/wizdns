// Native stream socket ownership, readiness routing and asynchronous retirement.
const std = @import("std");
const compat = @import("../../platform/mod.zig").compat;
const owner_loop = @import("../owner_loop.zig");
const intrusive_list = @import("../intrusive_list.zig");
const WaitMetrics = @import("../wait_metrics.zig").WaitMetrics;

pub const Batch = struct { control: bool, ready_count: usize };
pub const Ready = struct { slot: usize, flags: i16 };

pub const Owner = struct {
    const Loop = owner_loop.OwnerLoop(compat.events.Backend, Record);
    pub const Storage = Loop.Storage;
    const Record = struct {
        object: ?owner_loop.ObjectId = null,
        watch: ?owner_loop.WatchId = null,
        connection: ?*anyopaque = null,
        fd: compat.socket.socket_t = undefined,
        interest: ?i16 = null,
        deadline_ns: ?u64 = null,
        detaching: bool = false,
        detached: ?compat.socket.socket_t = null,
        pending_ready: ?i16 = null,
        ready_link: intrusive_list.Link(@This()) = .{},
        expired: bool = false,
        tag: u8 = 0,
        expired_link: intrusive_list.Link(@This()) = .{},
    };
    ready: intrusive_list.List(Record, "ready_link") = .{},
    expired: intrusive_list.List(Record, "expired_link") = .{},
    loop: Loop,

    pub fn init(allocator: std.mem.Allocator, connection_limit: usize, metrics: *WaitMetrics) !Owner {
        if (connection_limit == 0) return error.InvalidCapacity;
        const capacity = try std.math.add(usize, try std.math.mul(usize, connection_limit, 2), 1);
        const count = std.math.cast(u32, capacity) orelse return error.CapacityExceeded;
        var loop = try Loop.init(allocator, count, count);
        loop.attachWaitMetrics(metrics);
        return .{ .loop = loop };
    }

    pub fn initShared(allocator: std.mem.Allocator, storage: *Storage, metrics: *WaitMetrics) !Owner {
        var loop = try Loop.initShared(allocator, storage);
        loop.attachWaitMetrics(metrics);
        return .{ .loop = loop };
    }

    /// Success transfers the fd and borrows the pointer until unregister; returns an owner-local slot.
    pub fn adopt(self: *Owner, fd: compat.socket.socket_t, connection_ptr: *anyopaque) !usize {
        const object = try self.loop.createObject();
        errdefer self.loop.releaseObject(object) catch compat.process.terminateFailure();
        const watch = try self.loop.adoptSocket(object, fd);
        self.loop.payloads[object.slot] = .{ .object = object, .watch = watch, .connection = connection_ptr, .fd = fd };
        return object.slot;
    }

    pub fn connection(self: *Owner, comptime T: type, slot: usize) ?*T {
        const record = self.registration(slot) orelse return null;
        return @ptrCast(@alignCast(record.connection.?));
    }

    pub fn setTag(self: *Owner, slot: usize, tag_value: u8) void {
        const record = self.registration(slot) orelse return;
        record.tag = tag_value;
    }

    pub fn tag(self: *const Owner, slot: usize) u8 {
        _ = self.loop.objectForSlot(slot) orelse return 0;
        return self.loop.payloads[slot].tag;
    }

    /// Rebind an adopted socket slot to a new protocol object on the same owner thread without detaching.
    pub fn rebind(self: *Owner, slot: usize, fd: compat.socket.socket_t, connection_ptr: *anyopaque, tag_value: u8) !void {
        const record = self.registration(slot) orelse return error.UnknownRegistration;
        if (record.fd != fd) return error.SocketIdentityChanged;
        if (record.detaching) return error.UnknownRegistration;
        self.clearReady(record);
        self.clearExpired(record);
        try self.loop.setDeadline(record.object.?, null);
        record.deadline_ns = null;
        record.connection = connection_ptr;
        record.tag = tag_value;
    }

    fn registration(self: *Owner, slot: usize) ?*Record {
        _ = self.loop.objectForSlot(slot) orelse return null;
        const record = &self.loop.payloads[slot];
        return if (record.connection != null) record else null;
    }

    pub fn modify(self: *Owner, fd: compat.socket.socket_t, slot: usize, interest: i16) !void {
        const record = self.registration(slot) orelse return error.UnknownRegistration;
        if (record.fd != fd) return error.SocketIdentityChanged;
        if (record.detaching or record.interest == interest) return;
        if (record.pending_ready) |*flags| flags.* &= compat.poll.POLL.HUP | compat.poll.POLL.ERR | compat.poll.POLL.NVAL;
        try self.loop.setInterest(record.watch.?, .{
            .read = (interest & compat.poll.POLL.IN) != 0,
            .write = (interest & compat.poll.POLL.OUT) != 0,
            // Only monitor peer write-half-close (RDHUP) when actively reading so half-closed clients
            // waiting for an in-flight query or receiving a response are not aborted prematurely.
            .terminal = (interest & compat.poll.POLL.IN) != 0,
        });
        record.interest = interest;
    }

    /// Removes all protocol references immediately; only the native record retains the fd.
    pub fn unregister(self: *Owner, slot: usize) void {
        const record = self.registration(slot) orelse return;
        self.clearReady(record);
        self.clearExpired(record);
        record.connection = null;
        self.loop.setDeadline(record.object.?, null) catch compat.process.terminateFailure();
        record.deadline_ns = null;
        if (record.detached) |fd| compat.socket.close(fd);
        if (record.watch) |watch| {
            self.loop.closeSocket(watch) catch compat.process.terminateFailure();
        } else {
            const object = record.object.?;
            record.* = .{};
            self.loop.releaseObject(object) catch compat.process.terminateFailure();
        }
    }

    /// Revoke native I/O; the socket stays here until retirement and takeDetached.
    pub fn detach(self: *Owner, slot: usize) !void {
        const record = self.registration(slot) orelse return error.UnknownRegistration;
        if (record.detaching) return;
        try self.loop.detachSocket(record.watch.?);
        self.clearReady(record);
        record.detaching = true;
        record.interest = 0;
    }

    /// Transfers a retired socket to the caller; null means REMOVE is still pending.
    pub fn takeDetached(self: *Owner, slot: usize) ?compat.socket.socket_t {
        const record = self.registration(slot) orelse return null;
        const fd = record.detached orelse return null;
        record.detached = null;
        return fd;
    }

    /// One absolute monotonic deadline per protocol object; null withdraws it.
    pub fn setDeadline(self: *Owner, slot: usize, deadline_ns: ?u64) !void {
        const record = self.registration(slot) orelse return error.UnknownRegistration;
        if (record.deadline_ns == deadline_ns) return;
        try self.loop.setDeadline(record.object.?, deadline_ns);
        self.clearExpired(record);
        record.deadline_ns = deadline_ns;
    }

    /// Control updates withdraw notices before their record or protocol slot can be reused.
    pub fn nextExpired(self: *Owner) ?usize {
        const record = self.expired.pop() orelse return null;
        record.expired = false;
        record.deadline_ns = null;
        return record.object.?.slot;
    }

    pub fn trigger(self: *Owner) void {
        self.loop.wake() catch compat.process.terminateFailure();
    }

    pub fn requestWork(self: *Owner, slot: usize) !void {
        const record = self.registration(slot) orelse return error.UnknownRegistration;
        try self.loop.schedule(record.object.?, .{ .work = true });
    }

    /// Consume before the next wait; callbacks may replace slots or change interest.
    pub fn nextReady(self: *Owner) ?Ready {
        while (self.ready.pop()) |record| {
            const pending = record.pending_ready.?;
            record.pending_ready = null;
            if (pending != 0) return .{ .slot = record.object.?.slot, .flags = pending };
        }
        return null;
    }

    pub fn wait(self: *Owner, timeout_ms: i32) !Batch {
        std.debug.assert(self.expired.len == 0 and self.ready.len == 0);
        const woke = try self.loop.wait(timeout_ms);
        while (self.loop.nextReady()) |object| {
            const record = &self.loop.payloads[object.id.slot];
            var flags: i16 = if (object.reasons.work) record.interest orelse 0 else 0;
            var closed = false;
            var detached = false;
            while (try self.loop.nextWatchEvent(object.id)) |event| switch (event.result) {
                .closed => closed = true,
                .detached => |fd| {
                    detached = true;
                    record.detached = fd;
                    flags = compat.poll.POLL.IN;
                },
                .ready => |observed| {
                    if (observed.read) flags |= compat.poll.POLL.IN;
                    if (observed.write) flags |= compat.poll.POLL.OUT;
                    if (observed.terminal) flags |= compat.poll.POLL.HUP;
                    if (observed.failed) flags |= compat.poll.POLL.ERR;
                },
            };
            if (detached) {
                record.watch = null;
            }
            if (closed) {
                std.debug.assert(record.connection == null);
                record.* = .{};
                try self.loop.releaseObject(object.id);
            } else if (record.connection != null) {
                if (object.reasons.timer) {
                    if (record.deadline_ns != null) {
                        record.expired = true;
                        self.expired.push(record);
                    }
                }
                if (flags != 0) {
                    record.pending_ready = flags;
                    self.ready.push(record);
                }
            }
        }
        return .{ .control = woke, .ready_count = self.ready.len };
    }

    fn clearReady(self: *Owner, record: *Record) void {
        if (record.pending_ready == null) return;
        self.ready.remove(record);
        record.pending_ready = null;
    }

    fn clearExpired(self: *Owner, record: *Record) void {
        if (!record.expired) return;
        self.expired.remove(record);
        record.expired = false;
    }

    /// Publishers have stopped and every protocol registration has been removed first.
    pub fn deinit(self: *Owner) void {
        for (self.loop.payloads, 0..) |*payload, slot| {
            if (self.loop.objectForSlot(slot) == null) continue;
            std.debug.assert(payload.connection == null);
        }
        std.debug.assert(self.ready.len == 0 and self.expired.len == 0);
        while (self.loop.watch_count != 0) {
            _ = self.loop.wait(-1) catch compat.process.terminateFailure();
            while (self.loop.nextReady()) |object| {
                var closed = false;
                while (self.loop.nextWatchEvent(object.id) catch compat.process.terminateFailure()) |event| {
                    if (event.result == .closed) closed = true;
                }
                if (closed) {
                    self.loop.payloads[object.id.slot] = .{};
                    self.loop.releaseObject(object.id) catch compat.process.terminateFailure();
                }
            }
        }
        self.loop.deinit();
        self.* = undefined;
    }
};
