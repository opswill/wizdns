// ingress/doh/stream/poller_pool.zig - Shared DoH stream poller pool.

const std = @import("std");
const runtime_metrics = @import("../../../runtime/metrics.zig");
const runtime_poller_pool = @import("../../../runtime/poller_pool.zig");

pub fn Pool(
    comptime Poller: type,
    comptime ConnectionJob: type,
    comptime init_each_fn: anytype,
) type {
    return struct {
        allocator: std.mem.Allocator,
        result_storage: Poller.ResultStorage = undefined,
        pollers: []Poller = &[_]Poller{},
        rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

        pub const QueueStatsPair = struct {
            ingress: runtime_metrics.QueueMetrics = .{},
            result: runtime_metrics.QueueMetrics = .{},
        };

        pub fn init(
            self: *@This(),
            allocator: std.mem.Allocator,
            poller_count: usize,
            init_ctx: anytype,
        ) !void {
            self.* = .{ .allocator = allocator };
            self.result_storage = try Poller.ResultStorage.init(allocator, std.math.cast(u32, 2 * init_ctx.runtime.queries.?.limit) orelse return error.InvalidCapacity);
            errdefer self.result_storage.deinit();
            try runtime_poller_pool.initPollerPool(self, allocator, poller_count, .{ .base = init_ctx, .result_storage = &self.result_storage }, init_each_fn);
        }

        pub fn stop(self: *@This()) void {
            runtime_poller_pool.stopPollerPool(self);
            self.result_storage.deinit();
        }

        pub fn submit(self: *@This(), job: ConnectionJob) !void {
            try runtime_poller_pool.submitRoundRobinJob(self, job);
        }

        pub fn queueStats(self: *@This()) QueueStatsPair {
            var stats: QueueStatsPair = .{};
            for (self.pollers) |*poller| {
                const incoming = poller.incoming.queueStats();
                stats.ingress.depth += incoming.depth;
                stats.ingress.peak += incoming.peak;
                stats.ingress.dropped += incoming.dropped;
                stats.ingress.max_len = incoming.max_len;

                const results = poller.results.queueStats();
                stats.result.depth += results.depth;
                stats.result.peak += results.peak;
                stats.result.dropped += results.dropped;
                stats.result.max_len = results.max_len;
            }
            return stats;
        }
    };
}
