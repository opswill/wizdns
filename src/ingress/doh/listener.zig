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
const doh_http1 = @import("h1/connection.zig");
const doh_http2 = @import("h2/connection.zig");
const stream_handoff = @import("stream/handoff.zig");
const doh_stream_runtime = @import("stream/runtime.zig");
const stream_router = @import("stream/router.zig");

const SCOPE = "listener.doh";

// DoH listener 仍然属于 StreamRuntime。
// ownership 边界如下：
// - stream runtime 负责 listen/accept/stop/drain
// - stream/router 决定 TLS ALPN，stream/runtime 将连接交给对应 poller
// - H1/H2 poller pool 分别负责已归位的 HTTP/1.1、HTTP/2 连接

const MetricsRuntimeCtx = struct {
    runtime: *stream_runtime.Runtime,
    handoff_storage: *stream_handoff.Queue.Storage,
    router_pool: ?*doh_stream_runtime.RouterPool = null,
    h1_poller_pool: ?*doh_http1.PollerPool = null,
    h2_poller_pool: ?*doh_http2.PollerPool = null,
    ingress_peak: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    result_peak: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    fn snapshot(ctx_ptr: *anyopaque) metrics_lib.ListenerRuntimeSnapshot {
        const ctx: *MetricsRuntimeCtx = @ptrCast(@alignCast(ctx_ptr));
        var ingress: runtime_metrics.QueueMetrics = .{};
        var result: runtime_metrics.QueueMetrics = .{};

        if (ctx.router_pool) |pool| {
            const queue_stats = pool.queueStats();
            ingress.depth += queue_stats.ingress.depth;
            ingress.dropped += queue_stats.ingress.dropped;
            ingress.max_len += queue_stats.ingress.max_len;
        }
        if (ctx.h1_poller_pool) |pool| {
            const queue_stats = pool.queueStats();
            ingress.depth += queue_stats.ingress.depth;
            ingress.dropped += queue_stats.ingress.dropped;
            result.depth += queue_stats.result.depth;
            result.dropped += queue_stats.result.dropped;
            result.max_len += queue_stats.result.max_len;
        }
        if (ctx.h2_poller_pool) |pool| {
            const queue_stats = pool.queueStats();
            ingress.depth += queue_stats.ingress.depth;
            ingress.dropped += queue_stats.ingress.dropped;
            result.depth += queue_stats.result.depth;
            result.dropped += queue_stats.result.dropped;
            result.max_len += queue_stats.result.max_len;
        }

        ingress.max_len += ctx.handoff_storage.slots.len;
        ingress.peak = runtime_metrics.observePeak(&ctx.ingress_peak, ingress.depth);
        result.peak = runtime_metrics.observePeak(&ctx.result_peak, result.depth);

        var snapshot_value = metrics_lib.fromRuntimeMetricsSnapshotWithQueues(
            ctx.runtime.snapshot(.{}),
            ingress,
            result,
        );
        if (ctx.h2_poller_pool) |pool| {
            const streams = pool.pollers[0].streams.snapshot();
            snapshot_value.h2_stream_capacity = streams.capacity;
            snapshot_value.h2_stream_used = streams.used;
            snapshot_value.h2_stream_rejected = streams.rejected;
        }
        return snapshot_value;
    }
};

pub const MAX_ROUTER_POLLER_COUNT: usize = 2;

pub const StreamTopology = struct {
    router_pollers: usize,
    h1_pollers: usize,
    h2_pollers: usize,
    total_pollers: usize,
};

pub fn streamTopology(workers: usize, http: @import("../../wire/mod.zig").alpn.DohVersions) StreamTopology {
    const router_pollers = @min(workers, MAX_ROUTER_POLLER_COUNT);
    const h1_pollers = if (http.http1) workers else 0;
    const h2_pollers = if (http.http2) workers else 0;
    return .{
        .router_pollers = router_pollers,
        .h1_pollers = h1_pollers,
        .h2_pollers = h2_pollers,
        .total_pollers = router_pollers + h1_pollers + h2_pollers,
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
    const router_poller_count = topology.router_pollers;
    const h1_enabled = http.http1;
    const h2_enabled = http.http2;
    const h1_poller_count = topology.h1_pollers;
    const h2_poller_count = topology.h2_pollers;

    var runtime = try stream_runtime.Runtime.init(allocator, .{
        .poller_count = topology.total_pollers,
    }, context.connections);
    defer runtime.deinit();

    runtime.configureAdmissionBudget(
        context.queries,
        (2 * runtime_budget.capacity),
    );
    runtime.runtime_metrics.report_query_capacity = context.report_query_capacity;
    logger.info(SCOPE, "DoH stream 拓扑: router_pollers={d} h1_pollers={d} h2_pollers={d}", .{ router_poller_count, h1_poller_count, h2_poller_count });

    var handoff_storage = try stream_handoff.Queue.Storage.init(allocator, runtime_core.capacity);
    defer handoff_storage.deinit();

    var h2_streams: ?doh_http2.StreamStorage = if (h2_enabled) try doh_http2.StreamStorage.init(allocator, 2 * runtime_core.capacity) else null;
    defer if (h2_streams) |*streams| streams.deinit();

    var h2_poller_pool: doh_http2.PollerPool = undefined;
    if (h2_enabled) h2_poller_pool.init(
        allocator,
        h2_poller_count,
        .{
            .allocator = allocator,
            .runtime = &runtime,
            .incoming_storage = &handoff_storage,
            .max_concurrent_streams = h2_max_concurrent_streams,
            .streams = &h2_streams.?,
        },
    ) catch |err| {
        logger.err(SCOPE, "初始化 poller 池失败: protocol=http2 error={s}", .{@errorName(err)});
        return err;
    };
    defer if (h2_enabled) h2_poller_pool.stop();

    var h2_handoff_target = stream_handoff.Target{
        .context = @ptrCast(&h2_poller_pool),
        .submit_fn = struct {
            fn f(ctx: *anyopaque, job: stream_handoff.ConnectionJob) !void {
                const pool: *doh_http2.PollerPool = @ptrCast(@alignCast(ctx));
                try pool.submit(job);
            }
        }.f,
    };

    var h1_poller_pool: doh_http1.PollerPool = undefined;
    if (h1_enabled) h1_poller_pool.init(
        allocator,
        h1_poller_count,
        .{
            .allocator = allocator,
            .runtime = &runtime,
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .incoming_storage = &handoff_storage,
        },
    ) catch |err| {
        logger.err(SCOPE, "初始化 poller 池失败: protocol=http1 error={s}", .{@errorName(err)});
        return err;
    };
    defer if (h1_enabled) h1_poller_pool.stop();

    var h1_handoff_target = stream_handoff.Target{
        .context = @ptrCast(&h1_poller_pool),
        .submit_fn = struct {
            fn f(ctx: *anyopaque, job: stream_handoff.ConnectionJob) !void {
                const pool: *doh_http1.PollerPool = @ptrCast(@alignCast(ctx));
                try pool.submit(job);
            }
        }.f,
    };

    var router_pool: doh_stream_runtime.RouterPool = undefined;
    router_pool.init(
        allocator,
        &runtime,
        router_poller_count,
        dispatcher,
        listener_name,
        &tls_ctx,
        if (h1_enabled) &h1_handoff_target else null,
        if (h2_enabled) &h2_handoff_target else null,
    ) catch |err| {
        logger.err(SCOPE, "初始化 DoH stream router 失败: error={s}", .{@errorName(err)});
        return err;
    };
    defer router_pool.stop();

    var metrics_runtime_ctx = MetricsRuntimeCtx{
        .runtime = &runtime,
        .handoff_storage = &handoff_storage,
        .router_pool = &router_pool,
        .h1_poller_pool = if (h1_enabled) &h1_poller_pool else null,
        .h2_poller_pool = if (h2_enabled) &h2_poller_pool else null,
    };
    const runtime_metrics_collector = metrics_registry.metricsCollector();
    if (runtime_metrics_collector) |collector| {
        collector.attachListenerRuntime(listener_name, @ptrCast(&metrics_runtime_ctx), MetricsRuntimeCtx.snapshot);
    }
    defer if (runtime_metrics_collector) |collector| collector.detachListenerRuntime(listener_name, @ptrCast(&metrics_runtime_ctx));

    try doh_stream_runtime.run(&runtime, addr, listener_name, context.startup_latch, &router_pool);
}
