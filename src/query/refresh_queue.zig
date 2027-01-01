// Bounded background refresh queue.

const std = @import("std");
const platform = @import("../platform/mod.zig");
const compat_poll = platform.compat.poll;
const compat_signal = platform.compat.signal;
const compat_wakeup = platform.compat.wakeup;
const upstream_async = @import("../upstream/async_operation.zig");
const cache_key_mod = @import("cache_key.zig");
const logger = @import("../observability/logger.zig");

const SCOPE = "query.refresh_queue";

const Key = struct { bytes: []const u8, epoch: u64 };

const KeyContext = struct {
    pub fn hash(_: KeyContext, key: Key) u64 {
        return std.hash.Wyhash.hash(key.epoch, key.bytes);
    }

    pub fn eql(_: KeyContext, a: Key, b: Key) bool {
        return a.epoch == b.epoch and std.mem.eql(u8, a.bytes, b.bytes);
    }
};

const Pending = std.HashMap(Key, void, KeyContext, std.hash_map.default_max_load_percentage);
pub const Outcome = enum { stored, superseded, uncacheable, timeout, canceled, failed };

pub const RefreshRequest = struct {
    outcome: Outcome = .superseded,
    cache_key: []u8,
    query_packet: []u8,
    policy_epoch: u64,
    generation: u64,
    listener_name: []u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    transport_profile: cache_key_mod.TransportProfile,
    refresh_timeout_ms: u32,
    allocator: std.mem.Allocator,

    fn payloadBytes(self: *const RefreshRequest) usize {
        return self.cache_key.len + self.query_packet.len + self.listener_name.len;
    }

    fn deinit(self: *RefreshRequest) void {
        self.allocator.free(self.cache_key.ptr[0..self.payloadBytes()]);
    }
};

pub const RefreshInput = struct {
    cache_key: []const u8,
    query_packet: []const u8,
    policy_epoch: u64,
    generation: u64,
    listener_name: ?[]const u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    transport_profile: cache_key_mod.TransportProfile,
    refresh_timeout_ms: u32,
};

pub const RefreshQueue = struct {
    buffer: []RefreshRequest,
    read_idx: usize,
    write_idx: usize,
    length: usize,
    active: usize,
    active_limit: usize,
    mutex: std.Io.Mutex,
    idle: std.Io.Condition,
    io: std.Io,
    allocator: std.mem.Allocator,
    wakeup: ?compat_wakeup.WakeupSocket,
    pending_keys: Pending,
    active_ops: std.ArrayList(ActiveOperationSlot),
    next_active_op_id: u64,
    stats: Stats = .{},
    stopping: bool = false,

    pub const WaitResult = enum {
        queue_ready,
        stop_requested,
        timeout,
        poll_failed,
    };

    pub const Stats = @import("../observability/metrics_snapshots.zig").RefreshSnapshot;

    pub const ActiveOperationToken = struct {
        id: u64,
    };

    const ActiveOperationSlot = struct {
        id: u64,
        cancel_data: ?upstream_async.CancelData = null,
        cancel_requested: bool = false,
        cancel_sent: bool = false,
    };

    pub fn init(io: std.Io, allocator: std.mem.Allocator, budget: @import("../runtime/limits.zig").RefreshBudget) !RefreshQueue {
        const capacity = budget.waiting;
        const active_limit = budget.active;
        if ((active_limit == 0) != (capacity == 0) or (active_limit == 0) != (budget.payload_bytes == 0)) return error.InvalidQueueCapacity;
        const key_capacity = std.math.add(usize, capacity, active_limit) catch return error.InvalidQueueCapacity;
        const key_count = std.math.cast(u32, key_capacity) orelse return error.InvalidQueueCapacity;
        const buf = try allocator.alloc(RefreshRequest, capacity);
        errdefer allocator.free(buf);
        var pending_keys = Pending.init(allocator);
        errdefer pending_keys.deinit();
        if (key_count != 0) try pending_keys.ensureTotalCapacity(key_count);
        var active_ops = try std.ArrayList(ActiveOperationSlot).initCapacity(allocator, active_limit);
        errdefer active_ops.deinit(allocator);
        return .{
            .stats = .{ .payload_limit_bytes = budget.payload_bytes },
            .buffer = buf,
            .read_idx = 0,
            .write_idx = 0,
            .length = 0,
            .active = 0,
            .active_limit = active_limit,
            .mutex = .init,
            .idle = .init,
            .io = io,
            .allocator = allocator,
            .wakeup = if (active_limit != 0) try compat_wakeup.WakeupSocket.init() else null,
            .pending_keys = pending_keys,
            .active_ops = active_ops,
            .next_active_op_id = 1,
        };
    }

    pub fn put(self: *RefreshQueue, input: RefreshInput) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.pending_keys.contains(.{ .bytes = input.cache_key, .epoch = input.policy_epoch })) {
            self.stats.coalesced_total += 1;
            return error.DuplicateRefresh;
        }
        errdefer self.stats.rejected_total += 1;
        if (self.stopping or self.length >= self.buffer.len) return error.QueueFull;

        const listener = input.listener_name orelse "";
        const size = input.cache_key.len + input.query_packet.len + listener.len;
        if (size > self.stats.payload_limit_bytes - self.stats.payload_bytes) {
            self.stats.payload_rejected_total += 1;
            return error.QueueFull;
        }
        const data = try std.mem.concat(self.allocator, u8, &.{ input.cache_key, input.query_packet, listener });
        const key = data[0..input.cache_key.len];
        self.pending_keys.putAssumeCapacity(.{ .bytes = key, .epoch = input.policy_epoch }, {});
        self.buffer[self.write_idx] = .{
            .cache_key = key,
            .query_packet = data[key.len..][0..input.query_packet.len],
            .listener_name = data[key.len + input.query_packet.len ..],
            .source_addr = input.source_addr,
            .transport_profile = input.transport_profile,
            .refresh_timeout_ms = input.refresh_timeout_ms,
            .policy_epoch = input.policy_epoch,
            .generation = input.generation,
            .allocator = self.allocator,
        };
        self.write_idx = (self.write_idx + 1) % self.buffer.len;
        self.length += 1;
        self.stats.queue_total += 1;
        self.stats.payload_bytes += data.len;
        self.stats.peak_payload_bytes = @max(self.stats.peak_payload_bytes, self.stats.payload_bytes);
        if (self.length == 1) self.wakeup.?.trigger();
    }

    fn hasRunnableLocked(self: *const RefreshQueue) bool {
        return !self.stopping and self.length != 0 and self.active < self.active_limit and self.active_ops.items.len < self.active_limit;
    }

    pub fn hasRunnable(self: *RefreshQueue) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.hasRunnableLocked();
    }

    pub fn get(self: *RefreshQueue) ?RefreshRequest {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (!self.hasRunnableLocked()) return null;
        const request = self.buffer[self.read_idx];
        self.read_idx = (self.read_idx + 1) % self.buffer.len;
        self.length -= 1;
        self.active += 1;
        self.stats.processed_total += 1;
        return request;
    }

    fn notifyProgressLocked(self: *RefreshQueue) void {
        // Shutdown may destroy the wakeup after the drain barrier is released.
        if (self.hasRunnableLocked()) self.wakeup.?.trigger();
        if (self.active == 0 and self.active_ops.items.len == 0) self.idle.signal(self.io);
    }

    /// Consumes the request before releasing its active slot or waking shutdown.
    pub fn complete(self: *RefreshQueue, request: *RefreshRequest) void {
        self.mutex.lockUncancelable(self.io);
        _ = self.pending_keys.remove(.{ .bytes = request.cache_key, .epoch = request.policy_epoch });
        const bytes = request.payloadBytes();
        self.mutex.unlock(self.io);
        request.deinit();
        self.mutex.lockUncancelable(self.io);
        self.stats.payload_bytes -= bytes;
        switch (request.outcome) {
            inline else => |outcome| @field(self.stats, @tagName(outcome) ++ "_total") += 1,
        }
        self.active -= 1;
        self.notifyProgressLocked();
        self.mutex.unlock(self.io);
    }

    pub fn registerActiveOperation(self: *RefreshQueue) ActiveOperationToken {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const token = ActiveOperationToken{ .id = self.next_active_op_id };
        self.next_active_op_id +%= 1;
        if (self.next_active_op_id == 0) self.next_active_op_id = 1;
        std.debug.assert(self.active_ops.items.len < self.active_limit);
        self.active_ops.appendAssumeCapacity(.{ .id = token.id, .cancel_requested = self.stopping });
        return token;
    }

    pub fn publishActiveOperation(self: *RefreshQueue, token: ActiveOperationToken, operation_cancel: upstream_async.CancelData) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.findActiveOperationIndexLocked(token)) |idx| {
            const slot = &self.active_ops.items[idx];
            slot.cancel_data = operation_cancel;
            slot.cancel_sent = slot.cancel_requested;
            return slot.cancel_requested;
        }
        return true;
    }

    pub fn unregisterActiveOperation(self: *RefreshQueue, token: ActiveOperationToken) void {
        self.mutex.lockUncancelable(self.io);
        if (self.findActiveOperationIndexLocked(token)) |idx| {
            _ = self.active_ops.orderedRemove(idx);
        }
        self.notifyProgressLocked();
        self.mutex.unlock(self.io);
    }

    pub fn cancelActiveOperations(self: *RefreshQueue) void {
        while (true) {
            var cancel_data: ?upstream_async.CancelData = null;
            self.mutex.lockUncancelable(self.io);
            for (self.active_ops.items) |*slot| {
                slot.cancel_requested = true;
                if (!slot.cancel_sent) {
                    if (slot.cancel_data) |data| {
                        cancel_data = data;
                        slot.cancel_sent = true;
                        break;
                    }
                }
            }
            self.mutex.unlock(self.io);

            if (cancel_data) |*data| {
                data.cancel();
            } else {
                return;
            }
        }
    }

    fn findActiveOperationIndexLocked(self: *RefreshQueue, token: ActiveOperationToken) ?usize {
        for (self.active_ops.items, 0..) |slot, idx| {
            if (slot.id == token.id) return idx;
        }
        return null;
    }

    pub fn count(self: *RefreshQueue) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.length;
    }

    pub fn activeCount(self: *RefreshQueue) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.active;
    }

    pub fn snapshotStats(self: *RefreshQueue) Stats {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var snapshot = self.stats;
        snapshot.queue_depth = self.length;
        snapshot.active = self.active;
        return snapshot;
    }

    pub fn wait(self: *RefreshQueue, timeout_ms: i32) WaitResult {
        const stop_fd = compat_signal.stopWakeupFd();
        var fds = [_]compat_poll.pollfd{
            .{ .fd = if (self.wakeup) |wake| wake.recv_sock else compat_poll.INVALID_FD, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
            .{ .fd = stop_fd orelse compat_poll.INVALID_FD, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
        };
        if (self.wakeup == null and stop_fd == null) return .poll_failed;
        const active_fds = if (self.wakeup == null) fds[1..2] else if (stop_fd != null) fds[0..2] else fds[0..1];

        const ready = compat_poll.poll(active_fds, timeout_ms) catch |err| {
            if (err == error.Interrupted) return .timeout;
            logger.warn(SCOPE, "刷新队列 poll 失败: error={any}", .{err});
            return .poll_failed;
        };
        if (ready == 0) return .timeout;

        if (compat_poll.hasError(fds[0].revents) or (stop_fd != null and compat_poll.hasError(fds[1].revents))) {
            logger.warn(SCOPE, "刷新队列 poll fd 失效: queue_revents={d} stop_revents={d}", .{ fds[0].revents, fds[1].revents });
            return .poll_failed;
        }

        const input_mask: compat_poll.Revents = @intCast(compat_poll.POLL.IN);
        if (stop_fd != null and (fds[1].revents & input_mask) != 0) {
            return .stop_requested;
        }

        if ((fds[0].revents & input_mask) != 0) {
            self.wakeup.?.drain() catch |err| {
                logger.warn(SCOPE, "刷新队列 wakeup 消费失败: error={s}", .{@errorName(err)});
                return .poll_failed;
            };
            return .queue_ready;
        }

        return .timeout;
    }

    pub fn deinit(self: *RefreshQueue) void {
        self.mutex.lockUncancelable(self.io);
        self.stopping = true;
        self.mutex.unlock(self.io);
        self.cancelActiveOperations();

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (self.active != 0 or self.active_ops.items.len != 0) {
            self.idle.waitUncancelable(self.io, &self.mutex);
        }

        var i: usize = 0;
        while (i < self.length) : (i += 1) {
            var req = self.buffer[(self.read_idx + i) % self.buffer.len];
            req.deinit();
        }

        self.pending_keys.deinit();
        self.active_ops.deinit(self.allocator);
        self.allocator.free(self.buffer);
        self.length = 0;
        if (self.wakeup) |*wake| wake.deinit();
    }
};
