// Poller thread pool lifecycle.

const std = @import("std");

pub fn initPollerPool(
    poller_pool: anytype,
    allocator: std.mem.Allocator,
    poller_count: usize,
    init_ctx: anytype,
    comptime init_each_fn: anytype,
) !void {
    const PollerType = @TypeOf(poller_pool.pollers[0]);

    poller_pool.allocator = allocator;
    poller_pool.pollers = try allocator.alloc(PollerType, poller_count);
    var initialized: usize = 0;
    errdefer {
        for (poller_pool.pollers[0..initialized]) |*poller| poller.stop();
        allocator.free(poller_pool.pollers);
        poller_pool.pollers = &.{};
    }

    for (poller_pool.pollers, 0..) |*poller, index| {
        try init_each_fn(poller, index, init_ctx);
        initialized += 1;
        try poller.start();
    }
}

pub fn stopPollerPool(poller_pool: anytype) void {
    for (poller_pool.pollers) |*poller| poller.stop();
    poller_pool.allocator.free(poller_pool.pollers);
    poller_pool.pollers = &.{};
}

/// Connections already hold admission; a full shared queue fails without rescanning owners.
pub fn submitRoundRobinJob(poller_pool: anytype, job: anytype) !void {
    if (poller_pool.pollers.len == 0) return error.QueueFull;
    const index = poller_pool.rr_index.fetchAdd(1, .monotonic) % poller_pool.pollers.len;
    try poller_pool.pollers[index].submitIncoming(job);
}
