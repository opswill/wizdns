// Shared QUIC listener runtime metrics snapshot adapter.

const std = @import("std");
const metrics_lib = @import("../../observability/metrics.zig");
const datagram_runtime = @import("../../runtime/listener/datagram_runtime.zig");
const owners = @import("connection_owner.zig");
const SendQueue = @import("send_queue.zig").Queue;
const runtime_metrics = @import("../../runtime/metrics.zig");

pub fn RuntimeCtx(comptime ResultQueue: type, comptime State: type) type {
    return struct {
        native_memory: *@import("../../runtime/native_memory.zig").Memory,
        stream_storage: *@import("../../runtime/listener/quic_streams.zig").Storage(State),
        runtime: *datagram_runtime.Runtime,
        results: []ResultQueue,
        incoming: []owners.Packets,
        input_pool: *owners.Pool,
        output: *SendQueue,
        ingress_peak: std.atomic.Value(usize) = .init(0),
        result_peak: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

        pub fn snapshot(ctx_ptr: *anyopaque) metrics_lib.ListenerRuntimeSnapshot {
            const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
            const result_stats = aggregate(ctx.results, &ctx.result_peak);
            var ingress_stats = aggregate(ctx.incoming, &ctx.ingress_peak);
            ingress_stats.dropped += ctx.input_pool.droppedCount();
            var snapshot_value = ctx.runtime.runtime_metrics.snapshot(.{});
            snapshot_value.active_units = if (ctx.runtime.runtime_metrics.report_query_capacity) ctx.runtime.connections.active.load(.acquire) else 0;
            var value = metrics_lib.fromRuntimeMetricsSnapshotWithQueues(
                snapshot_value,
                ingress_stats,
                result_stats,
            );
            value.packet_buffer_allocated = ctx.input_pool.allocatedCount() + ctx.output.packets.len;
            value.packet_buffer_bytes = ctx.input_pool.allocatedCount() * @sizeOf(owners.Packet) + ctx.output.packets.len * @sizeOf(SendQueue.Packet);
            value.quic_native_capacity_bytes = ctx.native_memory.limit_bytes;
            value.quic_native_used_bytes = ctx.native_memory.used_bytes.load(.monotonic);
            value.quic_native_rejected = ctx.native_memory.rejected.load(.monotonic);
            const streams = ctx.stream_storage.snapshot();
            value.quic_stream_capacity = streams.capacity;
            value.quic_stream_used = streams.used;
            value.quic_stream_rejected = streams.rejected;
            const ids = ctx.stream_storage.ids.snapshot();
            value.quic_id_range_capacity = ids.capacity;
            value.quic_id_range_used = ids.used;
            value.quic_id_range_rejected = ids.rejected;
            return value;
        }
    };
}

fn aggregate(queues: anytype, peak: *std.atomic.Value(usize)) runtime_metrics.QueueMetrics {
    var value: runtime_metrics.QueueMetrics = .{};
    for (queues) |*queue| {
        const state = queue.queueStats();
        value.depth += state.depth;
        value.max_len = state.max_len;
        value.dropped += state.dropped;
        value.oldest_age_ms = @max(value.oldest_age_ms, state.oldest_age_ms);
    }
    value.peak = runtime_metrics.observePeak(peak, value.depth);
    return value;
}
