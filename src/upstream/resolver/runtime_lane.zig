// upstream/resolver/runtime_lane.zig - runtime transport lane owner state

const std = @import("std");
const compat_atomic = @import("../../platform/mod.zig").compat.atomic;
const async_driver = @import("../../outbound/dns_client/async_driver.zig");
const driver_pool = @import("driver_pool.zig");
const lane_primitives = @import("lanes.zig");
const owner_mailbox = @import("../../runtime/owner_mailbox.zig");
const compat = @import("../../platform/mod.zig").compat;

const Control = @import("runtime_control.zig").Control;

const RuntimeLaneCapacity = lane_primitives.RuntimeLaneCapacity;
const CONTROL_BATCH_LIMIT: usize = 64;

pub const CompletionSink = struct {
    const CONTEXT_STORAGE_ALIGN: comptime_int = @max(@alignOf(usize), @alignOf(u64));
    ctx: *anyopaque = undefined,
    complete: *const fn (*anyopaque, async_driver.QueryResponse) void,
    drop: ?*const fn (*anyopaque) void = null,
    queued: ?*const fn (*anyopaque, u64) void = null,
    driver_started: ?*const fn (*anyopaque, u64) void = null,
    context_storage: [160]u8 align(CONTEXT_STORAGE_ALIGN) = undefined,
    inline_context: bool = false,

    pub fn init(comptime T: type, context_value: T) CompletionSink {
        comptime {
            if (@sizeOf(T) > 160 or @alignOf(T) > CONTEXT_STORAGE_ALIGN) @compileError("lane completion context exceeds storage");
        }
        var sink: CompletionSink = .{ .complete = T.complete, .drop = T.drop, .queued = T.queued, .driver_started = T.driverStarted, .inline_context = true };
        std.mem.bytesAsValue(T, sink.context_storage[0..@sizeOf(T)]).* = context_value;
        return sink;
    }

    fn context(self: *CompletionSink) *anyopaque {
        return if (self.inline_context) &self.context_storage else self.ctx;
    }
};

pub const PublishHook = struct {
    ctx: *anyopaque,
    publish: *const fn (*anyopaque) bool,
};

fn dropCompletionSink(sink_in: CompletionSink) void {
    var sink = sink_in;
    if (sink.drop) |drop_fn| drop_fn(sink.context());
}

const ActiveEntry = struct {
    lane: *RuntimeLane,
    token: async_driver.QueryToken,
    prev: ?*ActiveEntry = null,
    next: ?*ActiveEntry = null,
    retiring_canceled: bool = false,
    receiver: ControlMailbox.Receiver,
    request_id: [8]u8,
    deadline_ns: u64,
    sink: CompletionSink,
    owned_query: ?[]u8 = null,
    driver_submitted: bool = false,
};

const ControlMailbox = owner_mailbox.Mailbox(async_driver.QueryToken, async_driver.QueryToken, noreturn, ActiveEntry);

/// Server-wide stable records; every lane and retained publisher drains before destruction.
pub const Storage = struct {
    allocator: std.mem.Allocator,
    controls: ControlMailbox.Storage,
    entries: std.array_hash_map.Auto(async_driver.QueryToken, *ActiveEntry) = .empty,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Storage {
        // A callback can admit U replacements before its U terminal records are released.
        const count = std.math.cast(u32, try std.math.mul(usize, 2, capacity)) orelse return error.QueueCapacityTooLarge;
        var controls = try ControlMailbox.Storage.init(allocator, count);
        errdefer controls.deinit();
        var entries: std.array_hash_map.Auto(async_driver.QueryToken, *ActiveEntry) = .empty;
        errdefer entries.deinit(allocator);
        try entries.ensureTotalCapacity(allocator, count);
        return .{ .allocator = allocator, .controls = controls, .entries = entries };
    }

    pub fn deinit(self: *Storage) void {
        std.debug.assert(self.entries.count() == 0);
        self.entries.deinit(self.allocator);
        self.controls.deinit();
        self.* = undefined;
    }
};

pub fn alloc(allocator: std.mem.Allocator, drivers: []async_driver.AsyncDriver, storage: *Storage) ![]RuntimeLane {
    if (drivers.len == 0) return error.ProtocolHandlerNotInitialized;
    const lanes = try allocator.alloc(RuntimeLane, drivers.len);
    var inited: usize = 0;
    errdefer {
        for (lanes[0..inited]) |*lane| {
            lane.deinit();
        }
        allocator.free(lanes);
    }
    for (drivers, 0..) |driver, idx| {
        try lanes[idx].init(allocator, driver, storage);
        inited += 1;
    }
    return lanes;
}

/// RuntimeLane owns exactly one runtime transport driver instance.
/// Ownership model:
/// - 每个 runtime lane 由所属的 owner shard 线程推进
/// - query 线程只负责 submit/cancel；completion 直接投递给 token sink
pub const RuntimeLane = struct {
    allocator: std.mem.Allocator,
    driver: async_driver.AsyncDriver,
    driver_retired: bool = false,
    accepting_submits: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    storage: *Storage,
    entries_head: ?*ActiveEntry = null,
    entry_count: usize = 0,
    controls: ControlMailbox,
    completion_batch: @import("metrics.zig").CompletionBatch = .{},
    metrics_context: ?*anyopaque = null,
    publish_metrics: ?*const fn (*anyopaque, *@import("metrics.zig").CompletionBatch) void = null,
    inflight_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    confirmed_http1: std.atomic.Value(bool) = .init(false),
    cached_connection_reuse_total: compat_atomic.Value(u64) = .init(0),
    cached_connection_active: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    cached_connection_ready: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    cached_peer_capacity_known: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    cached_peer_stream_capacity: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    // Borrowed from runtime lifecycle; outlives owner join and publisher drain.
    control: ?*Control = null,
    control_index: usize = 0,

    pub fn init(self: *RuntimeLane, allocator: std.mem.Allocator, driver: async_driver.AsyncDriver, storage: *Storage) !void {
        self.* = .{
            .allocator = allocator,
            .driver = driver,
            .storage = storage,
            .controls = try ControlMailbox.initShared(&storage.controls, try owner_mailbox.nextIncarnation()),
        };
        self.refreshCapacitySnapshot();
    }

    fn findEntry(self: *RuntimeLane, token: async_driver.QueryToken) ?*ActiveEntry {
        const entry = self.storage.entries.get(token) orelse return null;
        return if (entry.lane == self) entry else null;
    }

    fn removeEntry(self: *RuntimeLane, entry: *ActiveEntry) void {
        std.debug.assert(entry.lane == self);
        if (entry.prev) |prev| prev.next = entry.next else self.entries_head = entry.next;
        if (entry.next) |next| next.prev = entry.prev;
        self.entry_count -= 1;
        const removed = self.storage.entries.swapRemove(entry.token);
        std.debug.assert(removed);
    }

    pub fn refreshCapacitySnapshot(self: *RuntimeLane) void {
        const metrics = self.driver.metrics();
        self.confirmed_http1.store(metrics.confirmed_http1, .release);
        self.cached_connection_reuse_total.store(metrics.connection_reuse_total, .release);
        self.cached_connection_active.store(metrics.multiplexed_connection_active, .release);
        self.cached_connection_ready.store(metrics.multiplexed_connection_ready, .release);
        self.cached_peer_capacity_known.store(metrics.multiplexed_peer_capacity_known, .release);
        self.cached_peer_stream_capacity.store(metrics.multiplexed_peer_stream_capacity, .release);
    }

    pub fn capacitySnapshot(self: *const RuntimeLane) RuntimeLaneCapacity {
        return .{
            .connection_active = self.cached_connection_active.load(.acquire),
            .connection_ready = self.cached_connection_ready.load(.acquire),
            .peer_capacity_known = self.cached_peer_capacity_known.load(.acquire),
            .peer_stream_capacity = self.cached_peer_stream_capacity.load(.acquire),
        };
    }

    /// Each operation reserves one submit and one cancellation message until owner cleanup.
    pub fn operationCapacity(self: *RuntimeLane) usize {
        return self.controls.slots.len;
    }

    pub fn tryReserve(self: *RuntimeLane, cap: usize) bool {
        if (!self.accepting_submits.load(.acquire)) return false;
        // Every reservation retains a cancellation slot until owner cleanup.
        const limit = @min(cap, self.operationCapacity());
        var current = self.inflight_count.load(.acquire);
        while (current < limit) {
            if (self.inflight_count.cmpxchgWeak(current, current + 1, .acq_rel, .acquire)) |actual| {
                current = actual;
                continue;
            }
            if (!self.accepting_submits.load(.acquire)) {
                _ = self.inflight_count.fetchSub(1, .acq_rel);
                return false;
            }
            return true;
        }
        return false;
    }

    pub fn releaseReservation(self: *RuntimeLane) void {
        _ = self.inflight_count.fetchSub(1, .acq_rel);
    }

    pub fn hasControlWork(self: *RuntimeLane) bool {
        return self.controls.state().pending != 0;
    }

    pub fn submit(self: *RuntimeLane, req: async_driver.QueryRequest, sink: CompletionSink, publish_hook: ?PublishHook) !bool {
        const query_copy = try self.allocator.dupe(u8, req.dns_query);
        errdefer self.allocator.free(query_copy);

        var publication = blk: {
            self.controls.mutex.lockUncancelable(std.Options.debug_io);
            defer self.controls.mutex.unlock(std.Options.debug_io);

            if (!self.accepting_submits.load(.acquire)) return error.Stopping;
            if (self.storage.entries.contains(req.token)) return error.DuplicateQueryToken;

            var receiver = try self.controls.submitReceiverLocked(req.token);
            const state = self.controls.stateAtLocked(receiver.ticket).?;
            state.* = .{
                .lane = self,
                .token = req.token,
                .next = self.entries_head,
                .receiver = receiver.retain() catch compat.process.terminateFailure(),
                .sink = sink,
                .request_id = req.request_id,
                .deadline_ns = req.deadline_ns,
                .owned_query = query_copy,
            };
            if (self.entries_head) |head| head.prev = state;
            self.entries_head = state;
            self.entry_count += 1;
            self.storage.entries.putAssumeCapacityNoClobber(req.token, state);
            if (state.sink.queued) |queued| queued(state.sink.context(), @import("../../platform/mod.zig").compat.time.monotonicNs());
            break :blk .{ .receiver = receiver, .cancel = if (publish_hook) |hook| hook.publish(hook.ctx) else false };
        };
        defer publication.receiver.deinit();
        self.control.?.notify(self.control_index);
        return publication.cancel;
    }

    /// Publishes cancellation only. The owner drops the retained sink during control drain;
    /// caller must not assume terminal cleanup has completed when this returns.
    pub fn cancel(self: *RuntimeLane, token: async_driver.QueryToken) void {
        var publisher: ?ControlMailbox.Receiver = null;
        defer if (publisher) |*receiver| receiver.deinit();

        self.controls.mutex.lockUncancelable(std.Options.debug_io);
        if (self.findEntry(token)) |entry| {
            if (self.controls.cancelRetainedLocked(entry.receiver.ticket, token) catch compat.process.terminateFailure()) {
                publisher = entry.receiver.retain() catch compat.process.terminateFailure();
            }
        }
        self.controls.mutex.unlock(std.Options.debug_io);

        if (publisher != null) if (self.control) |control| control.notify(self.control_index);
    }

    pub fn inflight(self: *const RuntimeLane) usize {
        return self.inflight_count.load(.acquire);
    }

    fn publishCompletion(self: *RuntimeLane, resp: async_driver.QueryResponse) bool {
        var entry: ?ActiveEntry = null;

        self.controls.mutex.lockUncancelable(std.Options.debug_io);
        if (self.findEntry(resp.token)) |active| {
            if (!self.controls.canceledLocked(active.receiver.ticket)) {
                entry = active.*;
                self.removeEntry(active);
            }
        }
        self.controls.mutex.unlock(std.Options.debug_io);

        if (entry) |*active| {
            if (active.owned_query) |query| self.allocator.free(query);
            // The owner-stack sink remains valid if its slot is reused from the callback.
            self.releaseOperation(active.receiver);
            active.sink.complete(active.sink.context(), resp);
            return true;
        }

        var dropped = resp;
        dropped.body.deinit();
        return false;
    }

    /// Owning thread only, after stopOwned. Borrowed drivers remain with their caller.
    pub fn retireDriver(self: *RuntimeLane) void {
        std.debug.assert(!self.accepting_submits.load(.acquire) and !self.hasControlWork() and self.entry_count == 0);
        if (self.driver_retired) return;
        self.refreshCapacitySnapshot();
        self.driver.deinit();
        self.driver_retired = true;
        self.cached_connection_active.store(false, .release);
        self.cached_connection_ready.store(false, .release);
        self.cached_peer_capacity_known.store(false, .release);
        self.cached_peer_stream_capacity.store(0, .release);
        self.confirmed_http1.store(false, .release);
    }

    /// Seal publication before callbacks, then retire queued control ownership.
    /// Late submit failures retain their caller's sink.
    pub fn stopOwned(self: *RuntimeLane, err: anyerror) void {
        self.closeAdmission();
        self.failActive(err);
    }

    fn closeAdmission(self: *RuntimeLane) void {
        self.controls.mutex.lockUncancelable(std.Options.debug_io);
        defer self.controls.mutex.unlock(std.Options.debug_io);
        self.accepting_submits.store(false, .release);
        self.controls.stopping = true;
    }

    // Owner only; finish native and control ownership before notifying a reusable sink.
    fn retireCancel(self: *RuntimeLane, request: *ActiveEntry) void {
        const sink = request.sink;
        self.driver.cancel(request.token);
        if (request.owned_query) |query| self.allocator.free(query);
        self.releaseOperation(request.receiver);
        dropCompletionSink(sink);
    }

    pub fn failActive(self: *RuntimeLane, err: anyerror) void {
        self.retireEntries(err);
    }

    fn retireEntries(self: *RuntimeLane, err: ?anyerror) void {
        defer self.flushMetrics();
        defer if (!self.driver_retired) self.refreshCapacitySnapshot();
        self.controls.mutex.lockUncancelable(std.Options.debug_io);
        const entries = self.entries_head;
        var cursor = entries;
        while (cursor) |entry| {
            const removed = self.storage.entries.swapRemove(entry.token);
            std.debug.assert(removed);
            entry.retiring_canceled = self.controls.canceledLocked(entry.receiver.ticket);
            cursor = entry.next;
        }
        self.entries_head = null;
        self.entry_count = 0;
        // Detached entries own every message; consume all controls before releasing tickets.
        var messages: [16]ControlMailbox.Message = undefined;
        while (self.controls.drainToLocked(&messages) != 0) {}
        self.controls.mutex.unlock(std.Options.debug_io);

        cursor = entries;
        while (cursor) |record| {
            cursor = record.next;
            var entry = record.*;
            self.driver.cancel(entry.token);
            if (entry.owned_query) |query| self.allocator.free(query);
            self.releaseOperation(entry.receiver);
            if (entry.retiring_canceled or err == null) {
                dropCompletionSink(entry.sink);
                continue;
            }
            entry.sink.complete(entry.sink.context(), .{
                .token = entry.token,
                .err = err.?,
            });
        }
    }

    /// Owner only; each turn consumes at most CONTROL_BATCH_LIMIT messages without scratch allocation.
    pub fn drainControlQueues(self: *RuntimeLane, driver_allocator: std.mem.Allocator) bool {
        defer self.flushMetrics();
        var submits: [CONTROL_BATCH_LIMIT]struct { entry: *ActiveEntry, request: async_driver.OwnedQueryRequest } = undefined;
        var cancels: [CONTROL_BATCH_LIMIT]*ActiveEntry = undefined;
        var submit_count: usize = 0;
        var cancel_count: usize = 0;
        var control_remaining = false;
        {
            self.controls.mutex.lockUncancelable(std.Options.debug_io);
            defer self.controls.mutex.unlock(std.Options.debug_io);
            const total_pending = self.controls.message_count;
            const pending = @min(total_pending, CONTROL_BATCH_LIMIT);
            var messages: [CONTROL_BATCH_LIMIT]ControlMailbox.Message = undefined;
            const count = self.controls.drainToLocked(messages[0..pending]);
            std.debug.assert(count == pending);
            control_remaining = count < total_pending;
            for (messages[0..count]) |message| switch (message.payload) {
                .terminal => unreachable,
                .cancel => |token| {
                    const entry = self.findEntry(token).?;
                    self.removeEntry(entry);
                    cancels[cancel_count] = entry;
                    cancel_count += 1;
                },
                .submit => |token| {
                    const entry = self.controls.stateAtLocked(message.ticket) orelse continue;
                    if (self.controls.canceledLocked(entry.receiver.ticket)) continue;
                    const query = entry.owned_query orelse continue;
                    submits[submit_count] = .{ .entry = entry, .request = .{
                        .token = token,
                        .request_id = entry.request_id,
                        .dns_query = query,
                        .deadline_ns = entry.deadline_ns,
                    } };
                    submit_count += 1;
                    entry.owned_query = null;
                },
            };
        }

        // Requeue the locked snapshot's remainder. Later publishers notify their own work.
        if (control_remaining) self.control.?.notify(self.control_index);

        var needs_drive = false;

        for (cancels[0..cancel_count]) |entry| {
            needs_drive = needs_drive or entry.driver_submitted;
            self.retireCancel(entry);
        }

        for (submits[0..submit_count]) |*queued| {
            // Cancellation only publishes; this owner retains the slot through submit.
            const entry = queued.entry;
            const owned = &queued.request;
            if (entry.sink.driver_started) |started| started(entry.sink.context(), @import("../../platform/mod.zig").compat.time.monotonicNs());
            self.driver.submitOwned(owned, driver_allocator) catch |err| {
                self.allocator.free(owned.dns_query);
                _ = self.publishCompletion(.{
                    .token = owned.token,
                    .err = err,
                    .failure_origin = .local,
                });
                continue;
            };
            const retained = if (owned.dns_query.len == 0) null else owned.dns_query;
            if (!self.finishDriverSubmit(owned.token, retained)) {
                self.driver.cancel(owned.token);
                if (retained) |query| self.allocator.free(query);
            }
            needs_drive = true;
        }

        if (!needs_drive) self.refreshCapacitySnapshot();
        return needs_drive;
    }

    fn finishDriverSubmit(self: *RuntimeLane, token: async_driver.QueryToken, owned_query: ?[]u8) bool {
        self.controls.mutex.lockUncancelable(std.Options.debug_io);
        defer self.controls.mutex.unlock(std.Options.debug_io);

        const entry = self.findEntry(token) orelse return false;
        // A cancellation published during submit owns cleanup on the next control drain.
        entry.owned_query = owned_query;
        entry.driver_submitted = true;
        return true;
    }

    pub fn driveOwned(
        self: *RuntimeLane,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        driver_allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) !void {
        defer self.flushMetrics();
        driver_pool.releaseResponses(out);

        const has_ready_io = io_ready.hasAny();
        // Ready I/O must be inspected before expiry; no deadline scan is needed to choose that path.
        const next_deadline_ns = if (has_ready_io) null else self.driver.nextDeadlineNs();
        const result = if (next_deadline_ns != null and now_ns >= next_deadline_ns.?)
            self.driver.onTimeout(now_ns, driver_allocator, out)
        else
            self.driver.onEvent(now_ns, io_ready, driver_allocator, out);

        self.refreshCapacitySnapshot();

        for (out.items) |*resp| {
            var owned = resp.*;
            owned.body = async_driver.ResponseBody.moveFrom(&resp.body);
            _ = self.publishCompletion(owned);
        }
        out.clearRetainingCapacity();
        // Partial completions remain final even when a later operation failed.
        try result;
    }

    fn releaseOperation(self: *RuntimeLane, receiver_in: ControlMailbox.Receiver) void {
        var receiver = receiver_in;
        const ticket = receiver.ticket;
        receiver.deinit();
        self.controls.release(ticket) catch compat.process.terminateFailure();
        self.releaseReservation();
    }

    fn flushMetrics(self: *RuntimeLane) void {
        if (self.publish_metrics) |publish| publish(self.metrics_context.?, &self.completion_batch);
    }

    pub fn deinit(self: *RuntimeLane) void {
        self.closeAdmission();
        self.retireEntries(null);
        self.controls.deinit();
    }
};
