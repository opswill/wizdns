// Length-prefixed stream listener poller pool.

const std = @import("std");
const stream_runtime = @import("../../runtime/listener/stream_runtime.zig");
const lifecycle = @import("../../runtime/listener/lifecycle.zig");
const dns_resolve = @import("../../platform/mod.zig").compat.dns_resolve;
const metrics_registry = @import("../../observability/metrics_registry.zig");
const MetricsCollector = @import("../../observability/metrics.zig").MetricsCollector;
const Dispatcher = @import("../../query/mod.zig").Dispatcher;
const listener_limits = @import("../../runtime/limits.zig");
const runtime_metrics = @import("../../runtime/metrics.zig");
const runtime_poller_pool = @import("../../runtime/poller_pool.zig");

pub fn Pool(comptime Poller: type) type {
    return struct {
        allocator: std.mem.Allocator,
        incoming_storage: Poller.IncomingStorage = undefined,
        result_storage: Poller.ResultStorage = undefined,
        pollers: []Poller = &[_]Poller{},
        rr_index: std.atomic.Value(usize) = .init(0),

        pub const QueueStatsPair = struct {
            ingress: runtime_metrics.QueueMetrics = .{},
            result: runtime_metrics.QueueMetrics = .{},
        };

        pub fn init(
            self: *@This(),
            allocator: std.mem.Allocator,
            runtime: *stream_runtime.Runtime,
            runtime_budget: listener_limits.ListenerRuntime,
            dispatcher: *Dispatcher,
            listener_name: []const u8,
            tls_ctx: Poller.TlsCtx,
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
                const ready = poller.results.queueStats();
                stats.ingress.addActivity(incoming);
                stats.result.addActivity(ready);
                stats.ingress.max_len = incoming.max_len;
                stats.result.max_len = ready.max_len;
            }
            return stats;
        }

        const Self = @This();
        const Metrics = @import("runtime_metrics.zig").RuntimeContext(Self);

        const Startup = struct {
            allocator: std.mem.Allocator,
            budget: listener_limits.ListenerRuntime,
            dispatcher: *Dispatcher,
            listener_name: []const u8,
            tls_ctx: Poller.TlsCtx,
            metrics: *Metrics,
            collector: ?*MetricsCollector,

            fn start(pool: *Self, ctx: Startup) !void {
                try pool.init(ctx.allocator, ctx.metrics.runtime, ctx.budget, ctx.dispatcher, ctx.listener_name, ctx.tls_ctx);
                ctx.metrics.poller_pool = pool;
                if (ctx.collector) |collector| collector.attachListenerRuntime(ctx.listener_name, ctx.metrics, Metrics.snapshot);
            }

            pub fn beforeStop(ctx: Startup) void {
                if (ctx.collector) |collector| collector.detachListenerRuntime(ctx.listener_name, ctx.metrics);
                ctx.metrics.poller_pool = null;
            }
        };

        pub fn run(
            scope: []const u8,
            protocol: []const u8,
            addr: dns_resolve.Address,
            dispatcher: *Dispatcher,
            listener_name: []const u8,
            context: *lifecycle.Context,
            budget: listener_limits.ListenerRuntime,
            allocator: std.mem.Allocator,
            tls_ctx: Poller.TlsCtx,
        ) !void {
            var runtime = try stream_runtime.Runtime.init(allocator, .{ .poller_count = budget.workers }, context.connections);
            defer runtime.deinit();
            runtime.configureAdmissionBudget(context.queries, 2 * budget.capacity);
            runtime.runtime_metrics.report_query_capacity = context.report_query_capacity;
            var metrics: Metrics = .{ .runtime = &runtime };
            try stream_runtime.runPollerPoolRuntime(Self, &runtime, scope, protocol, addr, listener_name, context.startup_latch, Startup{
                .allocator = allocator,
                .budget = budget,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .tls_ctx = tls_ctx,
                .metrics = &metrics,
                .collector = metrics_registry.metricsCollector(),
            }, Startup.start);
        }
    };
}
