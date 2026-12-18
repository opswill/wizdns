// ingress/doh/listener.zig - DoH listener entrypoint
// DNS over HTTPS (DoH) listener implementation - RFC 8484 (HTTP/1.1 + HTTP/2)

const std = @import("std");
const query_mod = @import("../../query/mod.zig");
const metrics_registry = @import("../../observability/metrics_registry.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const logger = @import("../../observability/logger.zig");
const config = @import("../../config/mod.zig");
const runtime_metrics = @import("../../runtime/metrics.zig");
const listener_limits = @import("../../runtime/limits.zig");
const listener_tls = @import("../../transport/tls/listener_config.zig");
const lifecycle = @import("../../runtime/listener/lifecycle.zig");
const stream_runtime = @import("../../runtime/listener/stream_runtime.zig");
const platform = @import("../../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const doh_http2 = @import("h2/connection.zig");
const doh_stream_runtime = @import("stream/runtime.zig");
const stream_router = @import("stream/router.zig");

const SCOPE = "listener.doh";

// DoH stream listener 属于 StreamRuntime：
// - stream runtime 负责 listen/accept/stop/drain
// - W 个统一 StreamPoller 线程同线程完成 TLS ALPN 路由及已归位的 HTTP/1.1、HTTP/2 连接驱动

const MetricsRuntimeCtx = struct {
    runtime: *stream_runtime.Runtime,
    stream_pool: *doh_stream_runtime.StreamPool,
    h2_streams: ?*doh_http2.StreamStorage = null,
    ingress_peak: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    result_peak: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    fn snapshot(ctx_ptr: *anyopaque) metrics_lib.ListenerRuntimeSnapshot {
        const ctx: *MetricsRuntimeCtx = @ptrCast(@alignCast(ctx_ptr));
        const queue_stats = ctx.stream_pool.queueStats();
        var ingress = queue_stats.ingress;
        var result = queue_stats.result;

        ingress.peak = runtime_metrics.observePeak(&ctx.ingress_peak, ingress.depth);
        result.peak = runtime_metrics.observePeak(&ctx.result_peak, result.depth);

        var snapshot_value = metrics_lib.fromRuntimeMetricsSnapshotWithQueues(
            ctx.runtime.snapshot(.{}),
            ingress,
            result,
        );
        if (ctx.h2_streams) |streams| {
            const h2_stats = streams.snapshot();
            snapshot_value.h2_stream_capacity = h2_stats.capacity;
            snapshot_value.h2_stream_used = h2_stats.used;
            snapshot_value.h2_stream_rejected = h2_stats.rejected;
        }
        return snapshot_value;
    }
};

pub const StreamTopology = struct {
    pollers: usize,
    http1: bool,
    http2: bool,
    total_pollers: usize,
};

pub fn streamTopology(workers: usize, http: @import("../../wire/mod.zig").alpn.DohVersions) StreamTopology {
    return .{
        .pollers = workers,
        .http1 = http.http1,
        .http2 = http.http2,
        .total_pollers = workers,
    };
}

pub fn run(
    addr: dns_resolve.Address,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    context: *lifecycle.Context,
    tls_config: config.types.ListenerTLSConfig,
    runtime_core: listener_limits.ListenerRuntime,
    http: @import("../../wire/mod.zig").alpn.DohVersions,
    allocator: std.mem.Allocator,
) !void {
    var runtime_tls_cfg = listener_tls.fromConfigLike(tls_config);
    var stream_protocols: [2][]const u8 = undefined;
    runtime_tls_cfg.alpn_protocols = stream_router.streamAlpn(tls_config.alpn_protocols, &stream_protocols);
    var tls_ctx = try listener_tls.initServerTlsContext(allocator, listener_name, runtime_tls_cfg, null);
    defer tls_ctx.deinit();

    const runtime_budget = runtime_core;
    const h2_max_concurrent_streams: u32 = @intCast(runtime_budget.capacity);
    const topology = streamTopology(runtime_core.workers, http);

    var runtime = try stream_runtime.Runtime.init(allocator, .{
        .poller_count = topology.total_pollers,
    }, context.connections);
    defer runtime.deinit();

    runtime.configureAdmissionBudget(
        context.queries,
        (2 * runtime_budget.capacity),
    );
    runtime.runtime_metrics.report_query_capacity = context.report_query_capacity;
    logger.info(SCOPE, "DoH stream 拓扑: pollers={d} http1={} http2={}", .{ topology.pollers, topology.http1, topology.http2 });

    var h2_streams: ?doh_http2.StreamStorage = if (http.http2) try doh_http2.StreamStorage.init(allocator, 2 * runtime_core.capacity) else null;
    defer if (h2_streams) |*streams| streams.deinit();

    var stream_pool: doh_stream_runtime.StreamPool = undefined;
    stream_pool.init(
        allocator,
        &runtime,
        topology.pollers,
        http,
        dispatcher,
        listener_name,
        &tls_ctx,
        h2_max_concurrent_streams,
        if (h2_streams != null) &h2_streams.? else null,
    ) catch |err| {
        logger.err(SCOPE, "初始化 DoH stream poller 池失败: error={s}", .{@errorName(err)});
        return err;
    };
    defer stream_pool.stop();

    var metrics_runtime_ctx = MetricsRuntimeCtx{
        .runtime = &runtime,
        .stream_pool = &stream_pool,
        .h2_streams = if (h2_streams != null) &h2_streams.? else null,
    };
    const runtime_metrics_collector = metrics_registry.metricsCollector();
    if (runtime_metrics_collector) |collector| {
        collector.attachListenerRuntime(listener_name, @ptrCast(&metrics_runtime_ctx), MetricsRuntimeCtx.snapshot);
    }
    defer if (runtime_metrics_collector) |collector| collector.detachListenerRuntime(listener_name, @ptrCast(&metrics_runtime_ctx));

    try doh_stream_runtime.run(&runtime, addr, listener_name, context.startup_latch, &stream_pool);
}
