// query/refresh_queue.zig - DNS 缓存后台刷新队列

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const platform = @import("../platform/mod.zig");
const compat_poll = platform.compat.poll;
const compat_signal = platform.compat.signal;
const compat_wakeup = platform.compat.wakeup;
const upstream_async = @import("../upstream/async_operation.zig");
const Upstream = @import("../upstream/mod.zig").Upstream;
const cache_key_mod = @import("cache_key.zig");
const response_commit = @import("response_commit.zig");
const logger = @import("../observability/logger.zig");

const SCOPE = "query.refresh_queue";

/// 后台刷新请求
pub const RefreshRequest = struct {
    cache_key: []u8,
    query_packet: []u8,
    target_upstream: Upstream,
    listener_name: []u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    transport_profile: cache_key_mod.TransportProfile,
    refresh_timeout_ms: u32,
    write_mode: response_commit.WriteMode,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *RefreshRequest) void {
        self.allocator.free(self.cache_key);
        self.allocator.free(self.query_packet);
        self.allocator.free(self.listener_name);
    }
};

pub const RefreshInput = struct {
    cache_key: []const u8,
    query_packet: []const u8,
    target_upstream: Upstream,
    listener_name: ?[]const u8,
    source_addr: ?platform.compat.dns_resolve.Address,
    transport_profile: cache_key_mod.TransportProfile,
    refresh_timeout_ms: u32,
    write_mode: response_commit.WriteMode,
};

/// 线程安全的刷新队列（ring buffer 实现，消除每次 put/get 的堆分配开销）
pub const RefreshQueue = struct {
    buffer: []RefreshRequest, // 预分配的环形缓冲区，容量由 app 装配阶段派生。
    read_idx: usize,
    write_idx: usize,
    length: usize,
    active: usize,
    active_limit: usize,
    mutex: std.Io.Mutex,
    idle: std.Io.Condition,
    io: std.Io,
    allocator: std.mem.Allocator,
    wakeup: compat_wakeup.WakeupSocket,
    pending_keys: std.StringHashMap(void),
    active_ops: std.ArrayList(ActiveOperationSlot),
    next_active_op_id: u64,
    enqueued_total: compat_atomic.Value(u64),
    processed_total: compat_atomic.Value(u64),
    rejected_total: compat_atomic.Value(u64),
    coalesced_total: compat_atomic.Value(u64),

    pub const WaitResult = enum {
        queue_ready,
        stop_requested,
        timeout,
        poll_failed,
    };

    pub const Stats = struct {
        depth: usize,
        active: usize,
        queue_total: u64,
        processed_total: u64,
        rejected_total: u64,
        coalesced_total: u64,
    };

    pub const ActiveOperationToken = struct {
        id: u64,
    };

    const ActiveOperationSlot = struct {
        id: u64,
        cancel_data: ?upstream_async.CancelData = null,
        cancel_requested: bool = false,
        cancel_sent: bool = false,
    };

    pub fn init(io: std.Io, allocator: std.mem.Allocator, capacity: usize, active_limit: usize) !RefreshQueue {
        if (capacity == 0) return error.InvalidQueueCapacity;
        const key_capacity = std.math.add(usize, capacity, active_limit) catch return error.InvalidQueueCapacity;
        const key_count = std.math.cast(u32, key_capacity) orelse return error.InvalidQueueCapacity;
        const buf = try allocator.alloc(RefreshRequest, capacity);
        errdefer allocator.free(buf);
        var pending_keys = std.StringHashMap(void).init(allocator);
        errdefer pending_keys.deinit();
        try pending_keys.ensureTotalCapacity(key_count);
        var active_ops = try std.ArrayList(ActiveOperationSlot).initCapacity(allocator, active_limit);
        errdefer active_ops.deinit(allocator);
        return .{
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
            .wakeup = try compat_wakeup.WakeupSocket.init(),
            .pending_keys = pending_keys,
            .active_ops = active_ops,
            .next_active_op_id = 1,
            .enqueued_total = compat_atomic.Value(u64).init(0),
            .processed_total = compat_atomic.Value(u64).init(0),
            .rejected_total = compat_atomic.Value(u64).init(0),
            .coalesced_total = compat_atomic.Value(u64).init(0),
        };
    }

    pub fn put(self: *RefreshQueue, input: RefreshInput) !void {
        self.mutex.lockUncancelable(self.io);
        if (self.pending_keys.contains(input.cache_key)) {
            self.mutex.unlock(self.io);
            _ = self.coalesced_total.fetchAdd(1, .monotonic);
            return error.DuplicateRefresh;
        }
        if (self.length >= self.buffer.len) {
            self.mutex.unlock(self.io);
            _ = self.rejected_total.fetchAdd(1, .monotonic);
            return error.QueueFull;
        }

        const request = blk: {
            errdefer self.mutex.unlock(self.io);
            const key = try self.allocator.dupe(u8, input.cache_key);
            errdefer self.allocator.free(key);
            const packet = try self.allocator.dupe(u8, input.query_packet);
            errdefer self.allocator.free(packet);
            const listener = try self.allocator.dupe(u8, input.listener_name orelse "");
            break :blk RefreshRequest{
                .cache_key = key,
                .query_packet = packet,
                .target_upstream = input.target_upstream,
                .listener_name = listener,
                .source_addr = input.source_addr,
                .transport_profile = input.transport_profile,
                .refresh_timeout_ms = input.refresh_timeout_ms,
                .write_mode = input.write_mode,
                .allocator = self.allocator,
            };
        };
        const should_wake = self.length == 0;
        self.pending_keys.putAssumeCapacity(request.cache_key, {});
        self.buffer[self.write_idx] = request;
        self.write_idx = (self.write_idx + 1) % self.buffer.len;
        self.length += 1;
        self.mutex.unlock(self.io);
        _ = self.enqueued_total.fetchAdd(1, .monotonic);

        // 仅在队列由空变为非空时唤醒，减少高刷新率下无效 syscall。
        if (should_wake) {
            self.wakeup.trigger();
        }
    }

    fn hasRunnableLocked(self: *const RefreshQueue) bool {
        return self.length != 0 and self.active < self.active_limit and self.active_ops.items.len < self.active_limit;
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
        _ = self.processed_total.fetchAdd(1, .monotonic);
        return request;
    }

    fn notifyProgressLocked(self: *RefreshQueue) void {
        // Shutdown may destroy the wakeup after the drain barrier is released.
        if (self.hasRunnableLocked()) self.wakeup.trigger();
        if (self.active == 0 and self.active_ops.items.len == 0) self.idle.signal(self.io);
    }

    /// Consumes the request before releasing its active slot or waking shutdown.
    pub fn complete(self: *RefreshQueue, request: *RefreshRequest) void {
        self.mutex.lockUncancelable(self.io);
        _ = self.pending_keys.remove(request.cache_key);
        self.mutex.unlock(self.io);
        request.deinit();
        self.mutex.lockUncancelable(self.io);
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
        self.active_ops.appendAssumeCapacity(.{ .id = token.id });
        return token;
    }

    pub fn publishActiveOperation(self: *RefreshQueue, token: ActiveOperationToken, operation_cancel: upstream_async.CancelData) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.findActiveOperationIndexLocked(token)) |idx| {
            const slot = &self.active_ops.items[idx];
            slot.cancel_data = operation_cancel;
            slot.cancel_sent = false;
            if (slot.cancel_requested) {
                slot.cancel_sent = true;
                return true;
            }
            return false;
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

        return .{
            .depth = self.length,
            .active = self.active,
            .queue_total = self.enqueued_total.load(.monotonic),
            .processed_total = self.processed_total.load(.monotonic),
            .rejected_total = self.rejected_total.load(.monotonic),
            .coalesced_total = self.coalesced_total.load(.monotonic),
        };
    }

    pub fn wait(self: *RefreshQueue, timeout_ms: i32) WaitResult {
        const stop_fd = compat_signal.stopWakeupFd();
        var fds = [_]compat_poll.pollfd{
            .{ .fd = self.wakeup.recv_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
            .{ .fd = stop_fd orelse compat_poll.INVALID_FD, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
        };
        const active_fds = if (stop_fd != null) fds[0..2] else fds[0..1];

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
            self.wakeup.drain() catch |err| {
                logger.warn(SCOPE, "刷新队列 wakeup 消费失败: error={s}", .{@errorName(err)});
                return .poll_failed;
            };
            return .queue_ready;
        }

        return .timeout;
    }

    pub fn deinit(self: *RefreshQueue) void {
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
        self.wakeup.deinit();
    }
};
