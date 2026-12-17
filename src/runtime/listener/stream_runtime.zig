// src/runtime/listener/stream_runtime.zig - stream listener 共享运行时

const std = @import("std");
const Capacity = @import("../capacity.zig").Capacity;
const OwnerStorage = @import("stream_owner.zig").Owner.Storage;
const ConnectionStorage = @import("connection_index.zig").Storage;
const BackendDiagnostics = @import("../../observability/event_backend.zig").Tracker;
const logger = @import("../../observability/logger.zig");
const metrics = @import("../metrics.zig");
const shutdown = @import("../shutdown.zig");
const runtime_startup = @import("../startup_latch.zig");
const stream_acceptor = @import("stream_acceptor.zig");
const stream_poller = @import("stream_poller.zig");
const platform = @import("../../platform/mod.zig");

const compat_time = platform.compat.time;
const dns_resolve = platform.compat.dns_resolve;

pub const Config = struct {
    poller_count: usize,
    idle_timeout_cap_ms: ?u64 = null,
};

//
// - StreamRuntime is the shared listener skeleton for TCP / DoT / DoH.
// - runtime owns admission budget, shutdown state, and top-level listen/accept lifecycle.
// - protocol code only owns connection parsing/state machines plus queue-specific metrics.
pub const Runtime = struct {
    allocator: std.mem.Allocator,
    config: Config,
    shutdown_state: shutdown.ShutdownController = .{},
    runtime_metrics: metrics.RuntimeMetrics = .{},
    queries: ?*Capacity = null,
    connections: *Capacity,
    connection_storage: *ConnectionStorage,
    owner_storage: OwnerStorage,

    pub fn init(allocator: std.mem.Allocator, config: Config, connections: *Capacity) !Runtime {
        const connection_storage = try ConnectionStorage.create(allocator, try std.math.add(usize, connections.limit, config.poller_count));
        errdefer connection_storage.destroy();
        // Active and retiring objects share storage; handoff can retain one source per owner.
        const capacity = try std.math.add(usize, try std.math.mul(usize, connections.limit, 2), config.poller_count);
        const count = std.math.cast(u32, capacity) orelse return error.CapacityExceeded;
        return .{
            .allocator = allocator,
            .connections = connections,
            .connection_storage = connection_storage,
            .owner_storage = try OwnerStorage.init(allocator, count, count),
            .config = .{
                .poller_count = config.poller_count,
                .idle_timeout_cap_ms = config.idle_timeout_cap_ms,
            },
        };
    }

    pub fn deinit(self: *Runtime) void {
        self.owner_storage.deinit();
        self.connection_storage.destroy();
    }

    /// Bind before DNS admission; the shared domain must outlive all owners and completions.
    pub fn configureAdmissionBudget(self: *Runtime, queries: *Capacity, result_limit: usize) void {
        self.queries = queries;
        self.runtime_metrics.noteAdmissionHardCaps(queries.limit, result_limit);
    }

    pub fn tryAdmitInflightQuery(self: *Runtime) !void {
        if (!self.queries.?.tryAcquire()) {
            self.runtime_metrics.noteAdmissionRejectedIngressQueue();
            return error.ListenerAdmissionActiveUnitsExceeded;
        }
        self.runtime_metrics.noteInflightInc();
    }

    pub fn finishInflightQuery(self: *Runtime) void {
        self.runtime_metrics.noteInflightDec();
        self.queries.?.release();
    }

    pub fn snapshot(self: *const Runtime, queue: metrics.QueueMetrics) metrics.RuntimeMetricsSnapshot {
        var value = self.runtime_metrics.snapshot(queue);
        value.active_units = if (self.runtime_metrics.report_query_capacity) self.connections.active.load(.acquire) else 0;
        return value;
    }

    pub fn tryAdmitAcceptedConnection(self: *Runtime) !void {
        if (!self.connections.tryAcquire()) {
            self.runtime_metrics.noteAdmissionRejectedConnection();
            return error.ListenerAdmissionActiveUnitsExceeded;
        }
    }
};

//
// - unified stream listener entrypoint: create listen socket, boot pollers, publish ready, fan out accepts.
// - protocol poller pools remain responsible for connection-level parsing and response delivery.
pub fn runPollerPoolRuntime(
    comptime PollerPoolType: type,
    runtime: *Runtime,
    scope: []const u8,
    protocol_label: []const u8,
    addr: dns_resolve.Address,
    listener_name: []const u8,
    startup_latch: *runtime_startup.StartupLatch,
    init_ctx: anytype,
    comptime init_poller_pool_fn: anytype,
) !void {
    const server_sock = try stream_acceptor.createTcpServerSocket(addr, runtime.connections.limit);
    defer platform.compat.socket.close(server_sock);
    const bound_addr = try dns_resolve.Address.fromSocket(server_sock);

    var poller_pool: PollerPoolType = undefined;
    try init_poller_pool_fn(&poller_pool, init_ctx);
    errdefer {
        const InitCtx = @TypeOf(init_ctx);
        if (@typeInfo(InitCtx) == .@"struct" and @hasDecl(InitCtx, "beforeStop")) init_ctx.beforeStop();
        poller_pool.stop();
    }

    runtime_startup.notifyReady(scope, startup_latch, protocol_label, bound_addr, listener_name);
    const exit_reason = stream_acceptor.acceptIntoPollers(server_sock, runtime, &poller_pool, scope, protocol_label);

    _ = runtime.shutdown_state.requestStop();
    _ = runtime.shutdown_state.beginDraining();
    {
        const InitCtx = @TypeOf(init_ctx);
        if (@typeInfo(InitCtx) == .@"struct" and @hasDecl(InitCtx, "beforeStop")) init_ctx.beforeStop();
    }
    poller_pool.stop();
    _ = runtime.shutdown_state.finish();
    if (exit_reason == .failed) return error.ListenerRuntimeFailed;
}

/// On error, final completion delivery cannot be guaranteed. The thread entry
/// must terminate the process without freeing the poller or calling finish.
pub fn runSharedPollerLoop(
    poller: anytype,
    scope: []const u8,
    protocol_label: []const u8,
    comptime process_queues_fn: anytype,
    comptime close_on_stop_once_fn: anytype,
    comptime should_break_fn: anytype,
    comptime next_timeout_ms_fn: anytype,
    comptime handle_polled_events_fn: anytype,
    comptime finish_fn: anytype,
) !void {
    var diagnostics: BackendDiagnostics = .{};
    _ = diagnostics.report(scope, protocol_label, poller.poller_id, poller.event_backend.loop.backend.info());
    defer _ = diagnostics.report(scope, protocol_label, poller.poller_id, poller.event_backend.loop.backend.info());
    //
    // - 这里统一 stream/HTTP1 poller 的最外层事件循环骨架。
    // - 协议层只保留“处理队列 / 计算 timeout / 驱动连接事件”这些差异化回调。
    while (true) {
        process_queues_fn(poller);
        close_on_stop_once_fn(poller);
        if (should_break_fn(poller)) break;

        _ = diagnostics.report(scope, protocol_label, poller.poller_id, poller.event_backend.loop.backend.info());
        const timeout_ms = next_timeout_ms_fn(poller, compat_time.monotonicNs());
        const batch = stream_poller.waitForEvents(poller, timeout_ms) catch |err| {
            if (err == error.Interrupted) continue;
            logger.err(scope, "事件等待失败: protocol={s} poller={d} error={s}", .{ protocol_label, poller.poller_id, @errorName(err) });
            poller.stopping.store(true, .seq_cst);
            platform.compat.signal.requestFailure();
            return err;
        };
        _ = diagnostics.report(scope, protocol_label, poller.poller_id, poller.event_backend.loop.backend.info());
        if (batch.ready_count == 0 and !batch.control) {
            continue;
        }

        if (batch.control) {
            poller.runtime.runtime_metrics.noteWakeup();
        }

        handle_polled_events_fn(poller);
    }

    finish_fn(poller);
}
