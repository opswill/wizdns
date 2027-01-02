// ingress/dns_stream/runtime_metrics.zig - shared stream listener runtime metrics snapshot.

const std = @import("std");
const metrics_lib = @import("../../observability/metrics.zig");
const runtime_metrics = @import("../../runtime/metrics.zig");
const stream_runtime = @import("../../runtime/listener/stream_runtime.zig");

pub fn RuntimeContext(comptime PollerPool: type) type {
    return struct {
        runtime: *stream_runtime.Runtime,
        poller_pool: ?*PollerPool = null,
        ingress_peak: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        result_peak: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

        pub fn snapshot(ctx_ptr: *anyopaque) metrics_lib.ListenerRuntimeSnapshot {
            const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
            const queue_stats = if (ctx.poller_pool) |poller_pool| poller_pool.queueStats() else PollerPool.QueueStatsPair{};
            var ingress = queue_stats.ingress;
            var result = queue_stats.result;
            ingress.peak = @max(ingress.peak, runtime_metrics.observePeak(&ctx.ingress_peak, ingress.depth));
            result.peak = @max(result.peak, runtime_metrics.observePeak(&ctx.result_peak, result.depth));
            return metrics_lib.fromRuntimeMetricsSnapshotWithQueues(
                ctx.runtime.snapshot(.{}),
                ingress,
                result,
            );
        }
    };
}
