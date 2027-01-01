// Verifies refresh queue ownership, coalescing, capacity, and cancellation contracts.

const std = @import("std");
const wizdns = @import("wizdns");

const query = wizdns.query;
const upstream = wizdns.upstream;
const compat_poll = wizdns.platform.compat.poll;
const compat_socket = wizdns.platform.compat.socket;

const CleanupAllocator = struct {
    queue: *query.RefreshQueue,
    frees: usize = 0,
    freed_after_drain: bool = false,

    fn allocator(self: *@This()) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }

    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        return std.testing.allocator.rawAlloc(len, alignment, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.queue.mutex.lockUncancelable(self.queue.io);
        self.freed_after_drain = self.freed_after_drain or
            (self.queue.active == 0 and self.queue.active_ops.items.len == 0);
        self.queue.mutex.unlock(self.queue.io);
        self.frees += 1;
        std.testing.allocator.rawFree(memory, alignment, ret_addr);
    }
};

test "query.refresh_worker: drain barrier covers request cleanup and context allocation failure" {
    inline for (.{ false, true }) |fail_context| {
        var dispatcher = query.Dispatcher{
            .upstream = .{ .server = undefined },
            .refresh_queue = try query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }),
            .allocator = undefined,
        };
        defer dispatcher.refresh_queue.deinit();
        const store = try wizdns.cache.packet_store.PacketStore.init(std.testing.allocator, @import("../../support/cache_options.zig").make(1, 1024 * 1024));
        defer store.deinit();
        dispatcher.cache = store;
        const answer = [_]u8{ 0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4 };
        try std.testing.expect(try store.store("cleanup", &answer, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
        var cleanup = CleanupAllocator{ .queue = &dispatcher.refresh_queue };
        var failing = std.testing.FailingAllocator.init(cleanup.allocator(), .{
            .fail_index = if (fail_context) 0 else std.math.maxInt(usize),
        });
        dispatcher.allocator = failing.allocator();
        dispatcher.refresh_queue.allocator = cleanup.allocator();
        defer dispatcher.refresh_queue.allocator = std.testing.allocator;
        try dispatcher.refresh_queue.put(request("evicted"));
        query.processRefreshQueue(&dispatcher);
        try std.testing.expectEqual(1, dispatcher.refresh_queue.snapshotStats().superseded_total);
        try std.testing.expectEqual(0, failing.alloc_index);
        try std.testing.expectEqual(0, store.stats().misses);
        cleanup.frees = 0;
        // Inline failure and allocation failure both hold the drain barrier through payload cleanup.
        try dispatcher.refresh_queue.put(request("cleanup"));
        query.processRefreshQueue(&dispatcher);
        try std.testing.expect(cleanup.frees >= if (fail_context) @as(usize, 1) else 2);
        try std.testing.expect(!cleanup.freed_after_drain);
        try std.testing.expectEqual(@as(usize, 0), dispatcher.refresh_queue.activeCount());
        try std.testing.expectEqual(@as(usize, 0), dispatcher.refresh_queue.active_ops.items.len);
        try std.testing.expectEqual(@as(usize, 0), dispatcher.refresh_queue.pending_keys.count());
    }
}

fn request(key: []const u8) query.RefreshInput {
    return .{
        .cache_key = key,
        .query_packet = "query",
        .policy_epoch = wizdns.cache.policy_epoch.current(),
        .generation = 1,
        .listener_name = "udp-main",
        .source_addr = null,
        .transport_profile = .datagram,
        .refresh_timeout_ms = 100,
    };
}

test "query.refresh_queue: rejects zero capacity" {
    try std.testing.expectError(error.InvalidQueueCapacity, query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{ .waiting = 0, .active = 1, .payload_bytes = 4096 }));
}

test "query.refresh_queue: coalesces a key until completion" {
    const allocator = std.testing.allocator;
    var queue = try query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 2, .active = 1, .payload_bytes = 4096 });
    defer queue.deinit();

    try queue.put(request("same-key"));
    const duplicate = request("same-key");
    try std.testing.expectError(error.DuplicateRefresh, queue.put(duplicate));

    var first = queue.get() orelse return error.TestExpectedRefreshRequest;
    try std.testing.expectEqual(@as(usize, 1), queue.activeCount());
    queue.complete(&first);

    try queue.put(request("same-key"));
    var second = queue.get() orelse return error.TestExpectedRefreshRequest;
    queue.complete(&second);

    const stats = queue.snapshotStats();
    try std.testing.expectEqual(@as(u64, 2), stats.queue_total);
    try std.testing.expectEqual(@as(u64, 2), stats.processed_total);
    try std.testing.expectEqual(@as(u64, 1), stats.coalesced_total);
    try std.testing.expectEqual(@as(u64, 0), stats.rejected_total);
}

test "query.refresh_queue: rejects beyond configured capacity" {
    const allocator = std.testing.allocator;
    var queue = try query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 });
    defer queue.deinit();

    try queue.put(request("first"));
    const overflow = request("overflow");
    try std.testing.expectError(error.QueueFull, queue.put(overflow));

    var queued = queue.get() orelse return error.TestExpectedRefreshRequest;
    queue.complete(&queued);

    const stats = queue.snapshotStats();
    try std.testing.expectEqual(@as(u64, 1), stats.queue_total);
    try std.testing.expectEqual(@as(u64, 1), stats.rejected_total);
}

test "query.refresh_queue: reports an invalid wakeup fd" {
    var queue = try query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 });
    compat_socket.close(queue.wakeup.?.recv_sock);
    defer {
        queue.wakeup.?.recv_sock = compat_poll.INVALID_FD;
        queue.deinit();
    }

    try std.testing.expectEqual(query.RefreshQueue.WaitResult.poll_failed, queue.wait(0));
}

test "query.refresh_queue: tracks active and queued keys beyond queue capacity" {
    const allocator = std.testing.allocator;
    var queue = try query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 });
    defer queue.deinit();

    try queue.put(request("active"));
    var active = queue.get() orelse return error.TestExpectedRefreshRequest;
    try queue.put(request("queued"));

    queue.complete(&active);
    var queued = queue.get() orelse return error.TestExpectedRefreshRequest;
    queue.complete(&queued);
}

test "query.refresh_queue: cancellation before install is delivered once" {
    const CancelCounter = struct {
        count: *usize,

        fn cancel(self: *@This()) void {
            self.count.* += 1;
        }
    };

    var queue = try query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 });
    defer queue.deinit();

    const token = queue.registerActiveOperation();
    queue.cancelActiveOperations();

    var cancel_count: usize = 0;
    const operation = upstream.async_operation.AsyncOperation.init(
        CancelCounter,
        .{ .count = &cancel_count },
        CancelCounter.cancel,
    );
    try std.testing.expect(queue.publishActiveOperation(token, operation.cancelDataCopy()));
    var cancel_data = operation.cancelDataCopy();
    cancel_data.cancel();
    queue.cancelActiveOperations();

    try std.testing.expectEqual(@as(usize, 1), cancel_count);
    queue.unregisterActiveOperation(token);
}

test "query.refresh_queue: cancellation reaches each replacement operation" {
    const CancelCounter = struct {
        count: *usize,

        fn cancel(self: *@This()) void {
            self.count.* += 1;
        }
    };

    var queue = try query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 });
    defer queue.deinit();

    const token = queue.registerActiveOperation();
    queue.cancelActiveOperations();

    var cancel_count: usize = 0;
    const first = upstream.async_operation.AsyncOperation.init(
        CancelCounter,
        .{ .count = &cancel_count },
        CancelCounter.cancel,
    );
    try std.testing.expect(queue.publishActiveOperation(token, first.cancelDataCopy()));
    var first_cancel = first.cancelDataCopy();
    first_cancel.cancel();

    const second = upstream.async_operation.AsyncOperation.init(
        CancelCounter,
        .{ .count = &cancel_count },
        CancelCounter.cancel,
    );
    try std.testing.expect(queue.publishActiveOperation(token, second.cancelDataCopy()));
    var second_cancel = second.cancelDataCopy();
    second_cancel.cancel();
    queue.cancelActiveOperations();

    try std.testing.expectEqual(@as(usize, 2), cancel_count);
    queue.unregisterActiveOperation(token);
}

test "refresh rejection allocates nothing and allocation failure leaves no pending key" {
    const allocator = std.testing.allocator;
    var queue = try query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 });
    defer queue.deinit();
    try queue.put(request("active"));
    var active = queue.get().?;
    try queue.put(request("queued"));
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    queue.allocator = failing.allocator();
    defer queue.allocator = allocator;
    try std.testing.expectError(error.DuplicateRefresh, queue.put(request("active")));
    try std.testing.expectError(error.DuplicateRefresh, queue.put(request("queued")));
    try std.testing.expectError(error.QueueFull, queue.put(request("full")));
    try std.testing.expect(!failing.has_induced_failure);
    queue.complete(&active);
    var queued = queue.get().?;
    queue.complete(&queued);
    try std.testing.expectError(error.OutOfMemory, queue.put(request("oom")));
    try std.testing.expectEqual(@as(usize, 0), queue.pending_keys.count());
    try std.testing.expectEqual(@as(usize, 0), queue.count());
}

test "query.refresh_queue: prepared indices cover queued work and terminal callbacks without growing" {
    const limit = 17;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var queue = try query.RefreshQueue.init(std.testing.io, failing.allocator(), .{ .waiting = 1, .active = limit, .payload_bytes = 4096 });
    defer queue.deinit();
    const baseline = failing.allocated_bytes - failing.freed_bytes;
    var active: [limit]?query.RefreshRequest = @splat(null);
    var tokens: [limit]?query.RefreshQueue.ActiveOperationToken = @splat(null);
    defer {
        for (&active) |*entry| if (entry.*) |*req| {
            queue.complete(req);
        };
        for (tokens) |token| if (token) |value| queue.unregisterActiveOperation(value);
    }
    for (&active, &tokens, 0..) |*entry, *token, i| {
        var key_buf: [24]u8 = undefined;
        const key = try std.mem.print(&key_buf, "active-{d}", .{i});
        const before = failing.alloc_index;
        try queue.put(request(key));
        try std.testing.expectEqual(before + 1, failing.alloc_index);
        entry.* = queue.get().?;
        const registered = failing.alloc_index;
        token.* = queue.registerActiveOperation();
        try std.testing.expectEqual(registered, failing.alloc_index);
    }
    const before = failing.alloc_index;
    try queue.put(request("queued"));
    try std.testing.expectEqual(before + 1, failing.alloc_index);
    try std.testing.expectEqual(limit + 1, queue.pending_keys.count());
    try std.testing.expect(!queue.hasRunnable());
    try std.testing.expect(queue.get() == null);
    while (queue.wait(0) == .queue_ready) {}
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (&active) |*entry| {
        var req = entry.*.?;
        queue.complete(&req);
        entry.* = null;
    }
    try std.testing.expectEqual(0, queue.activeCount());
    try std.testing.expect(!queue.hasRunnable());
    try std.testing.expect(queue.get() == null);
    try std.testing.expectEqual(query.RefreshQueue.WaitResult.timeout, queue.wait(0));
    queue.unregisterActiveOperation(tokens[0].?);
    tokens[0] = null;
    try std.testing.expect(queue.hasRunnable());
    try std.testing.expectEqual(query.RefreshQueue.WaitResult.queue_ready, queue.wait(1000));
    active[0] = queue.get().?;
    tokens[0] = queue.registerActiveOperation();
    var req = active[0].?;
    queue.complete(&req);
    active[0] = null;
    for (&tokens) |*token| {
        queue.unregisterActiveOperation(token.*.?);
        token.* = null;
    }
    try std.testing.expectEqual(baseline, failing.allocated_bytes - failing.freed_bytes);
    try std.testing.expect(!failing.has_induced_failure);
}

fn prepareQueue(allocator: std.mem.Allocator) !void {
    var queue = try query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 3, .active = 2, .payload_bytes = 4096 });
    defer queue.deinit();
}

test "query.refresh_queue: preparation rolls back all allocations and disabled refresh stays idle" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, prepareQueue, .{});
    var queue = try query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{});
    defer queue.deinit();
    try std.testing.expectError(error.QueueFull, queue.put(request("disabled")));
    try std.testing.expect(queue.wakeup == null);
    try std.testing.expect(!queue.hasRunnable());
    try std.testing.expect(queue.get() == null);
    try std.testing.expectEqual(0, queue.activeCount());
}

test "refresh deduplication includes policy version and accounts active payload" {
    var queue = try query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{ .waiting = 2, .active = 1, .payload_bytes = 4096 });
    defer queue.deinit();
    var input = request("same");
    try queue.put(input);
    var first = queue.get().?;
    defer queue.complete(&first);
    input.policy_epoch += 1;
    try queue.put(input);
    const bytes = input.cache_key.len + input.query_packet.len + input.listener_name.?.len;
    const stats = queue.snapshotStats();
    try std.testing.expectEqual(2 * bytes, stats.payload_bytes);
    try std.testing.expectEqual(stats.payload_bytes, stats.peak_payload_bytes);
}

test "refresh payload budget includes active copies and releases on completion" {
    var queue = try query.RefreshQueue.init(std.testing.io, std.testing.allocator, .{ .waiting = 2, .active = 1, .payload_bytes = 16 });
    defer queue.deinit();
    try queue.put(request("123"));
    var active = queue.get().?;
    try std.testing.expectError(error.QueueFull, queue.put(request("4")));
    const stats = queue.snapshotStats();
    try std.testing.expectEqual(16, stats.payload_bytes);
    try std.testing.expectEqual(1, stats.payload_rejected_total);
    try std.testing.expectEqual(1, stats.rejected_total);
    queue.complete(&active);
    try std.testing.expectEqual(0, queue.snapshotStats().payload_bytes);
    try queue.put(request("4"));
}
