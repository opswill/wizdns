// Length-prefixed stream listener poller pool.

const std = @import("std");
const listener_limits = @import("../../runtime/limits.zig");
const runtime_metrics = @import("../../runtime/metrics.zig");
const runtime_poller_pool = @import("../../runtime/poller_pool.zig");

pub fn Pool(comptime Poller: type, comptime ConnectionJob: type) type {
    return struct {
        allocator: std.mem.Allocator,
        incoming_storage: Poller.IncomingStorage = undefined,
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
            runtime: anytype,
            runtime_budget: listener_limits.ListenerRuntime,
            dispatcher: anytype,
            listener_name: []const u8,
            tls_ctx: anytype,
        ) !void {
            self.* = .{ .allocator = allocator };

            self.incoming_storage = try Poller.IncomingStorage.init(allocator, runtime_budget.capacity);
            errdefer self.incoming_storage.deinit();
            self.result_storage = try Poller.ResultStorage.init(allocator, std.math.cast(u32, (2 * runtime_budget.capacity)) orelse return error.InvalidCapacity);
            errdefer self.result_storage.deinit();

            try runtime_poller_pool.initPollerPool(self, allocator, runtime_budget.workers, .{
                .allocator = allocator,
                .runtime = runtime,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .tls_ctx = tls_ctx,
                .incoming_storage = &self.incoming_storage,
                .result_storage = &self.result_storage,
            }, struct {
                fn f(poller: *Poller, poller_id: usize, init_ctx: anytype) !void {
                    try poller.init(
                        init_ctx.allocator,
                        init_ctx.runtime,
                        poller_id,
                        init_ctx.dispatcher,
                        init_ctx.listener_name,
                        init_ctx.tls_ctx,
                        init_ctx.incoming_storage,
                        init_ctx.result_storage,
                    );
                }
            }.f);
        }

        pub fn stop(self: *@This()) void {
            runtime_poller_pool.stopPollerPool(self);
            self.result_storage.deinit();
            self.incoming_storage.deinit();
        }

        pub fn queueStats(self: *@This()) QueueStatsPair {
            var stats: QueueStatsPair = .{};
            for (self.pollers) |*poller| {
                const incoming = poller.incoming.queueStats();
                stats.ingress.depth += incoming.depth;
                stats.ingress.peak += incoming.peak;
                stats.ingress.dropped += incoming.dropped;
                stats.ingress.max_len = incoming.max_len;

                const ready = poller.results.queueStats();
                stats.result.depth += ready.depth;
                stats.result.peak += ready.peak;
                stats.result.dropped += ready.dropped;
                stats.result.max_len = ready.max_len;
            }
            return stats;
        }

        pub fn submit(self: *@This(), job: ConnectionJob) !void {
            return runtime_poller_pool.submitRoundRobinJob(self, job);
        }
    };
}
