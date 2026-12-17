// src/runtime/poller_pool.zig - 多 poller 线程池与连接分发

const std = @import("std");

/// 初始化 poller 池并启动所有 poller。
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
    errdefer {
        allocator.free(poller_pool.pollers);
        poller_pool.pollers = &.{};
    }

    var initialized: usize = 0;
    errdefer {
        var index: usize = 0;
        while (index < initialized) : (index += 1) {
            poller_pool.pollers[index].stop();
        }
    }

    while (initialized < poller_count) {
        try init_each_fn(&poller_pool.pollers[initialized], initialized, init_ctx);
        initialized += 1;
        try poller_pool.pollers[initialized - 1].start();
    }
}

/// 停止并释放 poller 池。
pub fn stopPollerPool(poller_pool: anytype) void {
    const PollerType = @TypeOf(poller_pool.pollers[0]);

    for (poller_pool.pollers) |*poller| {
        poller.stop();
    }
    poller_pool.allocator.free(poller_pool.pollers);
    poller_pool.pollers = &[_]PollerType{};
}

/// Connections already hold admission; a full shared queue fails without rescanning owners.
pub fn submitRoundRobinJob(poller_pool: anytype, job: anytype) !void {
    if (poller_pool.pollers.len == 0) return error.QueueFull;
    const index = poller_pool.rr_index.fetchAdd(1, .monotonic) % poller_pool.pollers.len;
    try poller_pool.pollers[index].submitIncoming(job);
}
