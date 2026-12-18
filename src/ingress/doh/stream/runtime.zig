// ingress/doh/stream/runtime.zig - Unified DoH TCP/TLS/ALPN stream runtime (TLS router + H1/H2 on shared pollers).

const std = @import("std");
const ConnectionIndex = @import("../../../runtime/listener/connection_index.zig").Index;
const query_mod = @import("../../../query/mod.zig");
const logger = @import("../../../observability/logger.zig");
const runtime_queue = @import("../../../runtime/queue.zig");
const runtime_poller_pool = @import("../../../runtime/poller_pool.zig");
const runtime_threading = @import("../../../runtime/threading.zig");
const stream_acceptor_runtime = @import("../../../runtime/listener/stream_acceptor.zig");
const stream_connection = @import("../../../runtime/listener/stream_connection.zig");
const stream_io = @import("../../../transport/io/stream.zig");
const stream_poller = @import("../../../runtime/listener/stream_poller.zig");
const stream_runtime = @import("../../../runtime/listener/stream_runtime.zig");
const stream_vtable_runtime = @import("../../../runtime/listener/stream_vtable_runtime.zig");
const runtime_startup = @import("../../../runtime/startup_latch.zig");
const TLSContext = @import("../../../transport/tls/context.zig").TLSContext;
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const runtime_metrics = @import("../../../runtime/metrics.zig");
const platform = @import("../../../platform/mod.zig");
const alpn = @import("../../../wire/mod.zig").alpn;
const doh_http1 = @import("../h1/connection.zig");
const doh_http2 = @import("../h2/connection.zig");
const handoff = @import("handoff.zig");
const router = @import("router.zig");

const compat_socket = platform.compat.socket;
const StreamOwner = @import("../../../runtime/listener/stream_owner.zig").Owner;
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "listener.doh.stream";

const TAG_ROUTER: u8 = 0;
const TAG_H1: u8 = 1;
const TAG_H2: u8 = 2;

const IncomingJob = stream_acceptor_runtime.AcceptedConnectionJob;
const IncomingQueue = @import("../../../runtime/shared_queue.zig").Queue(IncomingJob);

pub const QueueStatsPair = struct {
    ingress: runtime_metrics.QueueMetrics = .{},
    result: runtime_metrics.QueueMetrics = .{},
};

const RouterConn = struct {
    allocator: std.mem.Allocator,
    tls_session: TLSSession,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    peer_addr: dns_resolve.Address,
    wait_io: enum { read, write } = .read,
    all_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    slot_index: ?usize = null,
    deadline_ns: ?u64 = null,
    admission: ?*@import("../../../runtime/capacity.zig").Capacity = null,
    socket_owned: bool = true,
    closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    reaped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn init(
        allocator: std.mem.Allocator,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        tls_ctx: *TLSContext,
        job: IncomingJob,
    ) !*RouterConn {
        const self = try allocator.create(RouterConn);
        errdefer allocator.destroy(self);

        const tls_session = try TLSSession.init(tls_ctx, job.sock, null);

        self.* = .{
            .allocator = allocator,
            .tls_session = tls_session,
            .admission = job.admission,
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .peer_addr = job.peer_addr,
            .deadline_ns = @import("../../../runtime/listener/mod.zig").deadline.afterMs(stream_io.LISTENER_HANDSHAKE_TIMEOUT_MS),
        };
        return self;
    }

    pub fn deinitResources(self: *RouterConn) void {
        self.tls_session.deinit();
        if (self.socket_owned) compat_socket.close(self.tls_session.socket_fd);
    }

    fn handoffJob(self: *RouterConn) handoff.ConnectionJob {
        const job: handoff.ConnectionJob = .{
            .allocator = self.allocator,
            .tls_session = self.tls_session.take(),
            .dispatcher = self.dispatcher,
            .listener_name = self.listener_name,
            .peer_addr = self.peer_addr,
            .conn_buf = .empty,
            .admission = self.admission,
        };
        self.admission = null;
        self.socket_owned = false;
        return job;
    }
};

pub const StreamPoller = struct {
    allocator: std.mem.Allocator,
    runtime: *stream_runtime.Runtime,
    connections_index: ConnectionIndex,
    poller_id: usize,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    tls_ctx: *TLSContext,
    wakeup: *StreamOwner,
    incoming: IncomingQueue,
    incoming_drain: std.ArrayList(IncomingJob) = .empty,
    event_backend: StreamOwner = undefined,
    all_conns: @import("../../../runtime/intrusive_list.zig").List(RouterConn, "all_link") = .{},
    h1: ?doh_http1.Poller = null,
    h2: ?doh_http2.Poller = null,
    thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    stop_closed_once: bool = false,

    fn init(
        self: *StreamPoller,
        allocator: std.mem.Allocator,
        runtime: *stream_runtime.Runtime,
        poller_id: usize,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        tls_ctx: *TLSContext,
        incoming_storage: *IncomingQueue.Storage,
        h1_result_storage: ?*doh_http1.ResultStorage,
        h2_result_storage: ?*doh_http2.ResultStorage,
        h2_max_concurrent_streams: u32,
        h2_streams: ?*doh_http2.StreamStorage,
    ) !void {
        self.* = .{
            .allocator = allocator,
            .runtime = runtime,
            .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
            .poller_id = poller_id,
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .tls_ctx = tls_ctx,
            .wakeup = undefined,
            .incoming = undefined,
            .event_backend = undefined,
        };
        errdefer self.incoming_drain.deinit(allocator);
        try self.incoming_drain.ensureTotalCapacityPrecise(allocator, platform.compat.events.MAX_BATCH_EVENTS);

        self.incoming = IncomingQueue.init(incoming_storage);
        errdefer {
            stream_acceptor_runtime.drainAcceptedQueue(&self.incoming);
            self.incoming.deinit();
        }

        self.event_backend = try StreamOwner.initShared(allocator, &runtime.owner_storage, &runtime.runtime_metrics.wait);
        errdefer self.event_backend.deinit();
        self.wakeup = &self.event_backend;

        if (h1_result_storage) |result_storage| {
            self.h1 = @as(doh_http1.Poller, undefined);
            self.h1.?.init(allocator, runtime, poller_id, dispatcher, listener_name, &self.event_backend, result_storage) catch |err| {
                self.h1 = null;
                return err;
            };
        }
        errdefer if (self.h1) |*h1| {
            h1.requestStop();
            h1.deinit();
        };

        if (h2_result_storage) |result_storage| {
            self.h2 = @as(doh_http2.Poller, undefined);
            self.h2.?.init(allocator, runtime, poller_id, &self.event_backend, result_storage, h2_max_concurrent_streams, h2_streams.?) catch |err| {
                self.h2 = null;
                return err;
            };
        }
    }

    pub fn start(self: *StreamPoller) !void {
        self.thread = try runtime_threading.spawn(pollerMain, .{self});
    }

    pub fn submitIncoming(self: *StreamPoller, job: IncomingJob) !void {
        switch (runtime_queue.pushAndWake(&self.incoming, job, self.wakeup)) {
            .queued => {},
            .full => return error.QueueFull,
        }
    }

    pub fn stop(self: *StreamPoller) void {
        if (self.h1) |*h1| h1.requestStop();
        if (self.h2) |*h2| h2.requestStop();
        self.stopping.store(true, .seq_cst);
        self.wakeup.trigger();
        if (self.thread) |t| t.join();
        self.thread = null;

        stream_acceptor_runtime.drainAcceptedQueue(&self.incoming);
        self.incoming.deinit();
        self.incoming_drain.deinit(self.allocator);
        if (self.h1) |*h1| h1.deinit();
        if (self.h2) |*h2| h2.deinit();
        self.event_backend.deinit();
    }
};

pub const StreamPool = struct {
    allocator: std.mem.Allocator,
    incoming_storage: IncomingQueue.Storage = undefined,
    h1_result_storage: ?doh_http1.ResultStorage = null,
    h2_result_storage: ?doh_http2.ResultStorage = null,
    pollers: []StreamPoller = &[_]StreamPoller{},
    rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn init(
        self: *StreamPool,
        allocator: std.mem.Allocator,
        runtime: *stream_runtime.Runtime,
        poller_count: usize,
        http: alpn.DohVersions,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        tls_ctx: *TLSContext,
        h2_max_concurrent_streams: u32,
        h2_streams: ?*doh_http2.StreamStorage,
    ) !void {
        self.* = .{ .allocator = allocator };
        self.incoming_storage = try IncomingQueue.Storage.init(allocator, runtime.connections.limit);
        errdefer self.incoming_storage.deinit();

        const result_limit = runtime.runtime_metrics.admission_hard_result_queue.load(.acquire);
        if (http.http1) {
            self.h1_result_storage = try doh_http1.ResultStorage.init(allocator, std.math.cast(u32, result_limit) orelse return error.CapacityExceeded);
        }
        errdefer if (self.h1_result_storage) |*s| s.deinit();

        if (http.http2) {
            self.h2_result_storage = try doh_http2.ResultStorage.init(allocator, std.math.cast(u32, result_limit) orelse return error.CapacityExceeded);
        }
        errdefer if (self.h2_result_storage) |*s| s.deinit();

        try runtime_poller_pool.initPollerPool(self, allocator, poller_count, .{
            .allocator = allocator,
            .runtime = runtime,
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .tls_ctx = tls_ctx,
            .incoming_storage = &self.incoming_storage,
            .h1_result_storage = if (self.h1_result_storage != null) &self.h1_result_storage.? else null,
            .h2_result_storage = if (self.h2_result_storage != null) &self.h2_result_storage.? else null,
            .h2_max_concurrent_streams = h2_max_concurrent_streams,
            .h2_streams = h2_streams,
        }, struct {
            fn f(poller: *StreamPoller, poller_id: usize, init_ctx: anytype) !void {
                try poller.init(
                    init_ctx.allocator,
                    init_ctx.runtime,
                    poller_id,
                    init_ctx.dispatcher,
                    init_ctx.listener_name,
                    init_ctx.tls_ctx,
                    init_ctx.incoming_storage,
                    init_ctx.h1_result_storage,
                    init_ctx.h2_result_storage,
                    init_ctx.h2_max_concurrent_streams,
                    init_ctx.h2_streams,
                );
            }
        }.f);
    }

    pub fn stop(self: *StreamPool) void {
        runtime_poller_pool.stopPollerPool(self);
        if (self.h2_result_storage) |*s| s.deinit();
        if (self.h1_result_storage) |*s| s.deinit();
        self.incoming_storage.deinit();
    }

    pub fn queueStats(self: *StreamPool) QueueStatsPair {
        var stats: QueueStatsPair = .{};
        for (self.pollers) |*poller| {
            const incoming = poller.incoming.queueStats();
            stats.ingress.depth += incoming.depth;
            stats.ingress.peak += incoming.peak;
            stats.ingress.dropped += incoming.dropped;
            stats.ingress.max_len = incoming.max_len;
            if (poller.h1) |*h1| {
                const res = h1.results.state();
                stats.result.depth += res.pending;
            }
            if (poller.h2) |*h2| {
                const res = h2.results.state();
                stats.result.depth += res.pending;
            }
        }
        if (self.h1_result_storage) |*s| stats.result.max_len += s.slots.len;
        if (self.h2_result_storage) |*s| stats.result.max_len += s.slots.len;
        return stats;
    }

    pub fn submit(self: *StreamPool, job: IncomingJob) !void {
        try runtime_poller_pool.submitRoundRobinJob(self, job);
    }
};

fn processIncoming(loop: *StreamPoller) void {
    std.debug.assert(loop.incoming_drain.capacity != 0);
    loop.incoming_drain.items.len = loop.incoming.drainTo(loop.incoming_drain.allocatedSlice());
    for (loop.incoming_drain.items) |job| {
        const conn = RouterConn.init(loop.allocator, loop.dispatcher, loop.listener_name, loop.tls_ctx, job) catch |err| {
            compat_socket.close(job.sock);
            if (job.admission) |admission| admission.release();
            logger.err(SCOPE, "初始化 DoH stream 连接失败: error={s}", .{@errorName(err)});
            continue;
        };
        stream_vtable_runtime.appendVTableConnection(RouterConn, loop, ROUTER_VTABLE, @ptrCast(loop), conn) catch |err| {
            logger.err(SCOPE, "注册 DoH stream 连接失败: error={s}", .{@errorName(err)});
            stream_connection.destroy(conn);
            continue;
        };
        if (conn.slot_index) |slot| loop.event_backend.setTag(slot, TAG_ROUTER);
    }
}

fn routeConnection(loop: *StreamPoller, conn: *RouterConn) !void {
    conn.tls_session.accept() catch |err| {
        switch (err) {
            error.WouldBlockRead => {
                conn.wait_io = .read;
                return;
            },
            error.WouldBlockWrite => {
                conn.wait_io = .write;
                return;
            },
            else => return err,
        }
    };

    const route = router.routeAlpn(conn.tls_session.getSelectedAlpn());
    switch (route) {
        .http2 => if (loop.h2 == null) return error.UnsupportedProtocol,
        .http1 => if (loop.h1 == null) return error.UnsupportedProtocol,
    }

    const slot = conn.slot_index orelse return error.UnknownRegistration;
    logger.debug(SCOPE, "TLS 握手完成，同线程移交协议: protocol={s} poller={d}", .{ @tagName(route), loop.poller_id });

    // Remove router bookkeeping without closing the socket slot, then hand off ownership in-place.
    stream_poller.removeActiveConnection(loop, conn);
    conn.slot_index = null;
    const job = conn.handoffJob();
    conn.closed.store(true, .release);
    stream_connection.destroy(conn);

    switch (route) {
        .http2 => doh_http2.adoptRouted(&loop.h2.?, slot, TAG_H2, job),
        .http1 => doh_http1.adoptRouted(&loop.h1.?, slot, TAG_H1, job),
    }
}

fn expireAllDeadlines(loop: *StreamPoller, now_ns: u64) void {
    while (loop.event_backend.nextExpired()) |slot| {
        switch (loop.event_backend.tag(slot)) {
            TAG_ROUTER => {
                const conn = loop.event_backend.connection(RouterConn, slot) orelse continue;
                const state = ROUTER_VTABLE.current_state(@ptrCast(loop), @ptrCast(conn));
                if (state.closed) continue;
                const deadline_ns = state.deadline_ns orelse continue;
                if (deadline_ns > now_ns) {
                    loop.event_backend.setDeadline(slot, deadline_ns) catch {
                        stream_vtable_runtime.closeVTableConnection(RouterConn, loop, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(loop), conn, .internal_error, "更新超时定时器失败");
                    };
                    continue;
                }
                stream_vtable_runtime.closeVTableConnection(RouterConn, loop, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(loop), conn, timeoutReason(conn), timeoutLabel(conn));
            },
            TAG_H1 => if (loop.h1) |*h1| doh_http1.handleExpired(h1, slot, now_ns),
            TAG_H2 => if (loop.h2) |*h2| doh_http2.handleExpired(h2, slot, now_ns),
            else => unreachable,
        }
    }
}

fn handleAllReady(loop: *StreamPoller) void {
    while (loop.event_backend.nextReady()) |event| {
        switch (loop.event_backend.tag(event.slot)) {
            TAG_ROUTER => {
                const conn = loop.event_backend.connection(RouterConn, event.slot) orelse continue;
                stream_vtable_runtime.handleVTablePollEvent(RouterConn, loop, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(loop), conn, event.flags, driveErrorReason);
            },
            TAG_H1 => if (loop.h1) |*h1| doh_http1.handleReady(h1, event.slot, event.flags),
            TAG_H2 => if (loop.h2) |*h2| doh_http2.handleReady(h2, event.slot, event.flags),
            else => unreachable,
        }
    }
}

fn pollerMain(loop: *StreamPoller) void {
    stream_runtime.runSharedPollerLoop(
        loop,
        SCOPE,
        "DoH-stream",
        struct {
            fn f(poller: *StreamPoller) void {
                processIncoming(poller);
                if (poller.h1) |*h1| doh_http1.processWork(h1);
                if (poller.h2) |*h2| doh_http2.processWork(h2);
                expireAllDeadlines(poller, platform.compat.time.monotonicNs());
            }
        }.f,
        struct {
            fn f(poller: *StreamPoller) void {
                if (poller.stopping.load(.seq_cst) and !poller.stop_closed_once) {
                    stream_vtable_runtime.closeAllOpenVTableConnections(RouterConn, poller, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(poller), .stopping, "listener stopping");
                    if (poller.h1) |*h1| doh_http1.closeAll(h1);
                    if (poller.h2) |*h2| doh_http2.closeAll(h2);
                    poller.stop_closed_once = true;
                }
                if (poller.h2) |*h2| doh_http2.processWork(h2);
            }
        }.f,
        struct {
            fn f(poller: *StreamPoller) bool {
                if (!poller.stopping.load(.seq_cst)) return false;
                if (poller.all_conns.len != 0 or poller.incoming.len() != 0) return false;
                if (poller.h1) |*h1| if (!doh_http1.isDrained(h1)) return false;
                if (poller.h2) |*h2| if (!doh_http2.isDrained(h2)) return false;
                return true;
            }
        }.f,
        struct {
            fn f(poller: *StreamPoller, _: u64) i32 {
                if (poller.incoming.len() != 0) return 0;
                if (poller.h1) |*h1| if (doh_http1.hasPendingWork(h1)) return 0;
                if (poller.h2) |*h2| if (doh_http2.hasPendingWork(h2)) return 0;
                return -1;
            }
        }.f,
        struct {
            fn f(poller: *StreamPoller) void {
                handleAllReady(poller);
            }
        }.f,
        struct {
            fn f(poller: *StreamPoller) void {
                stream_vtable_runtime.closeAllOpenVTableConnections(RouterConn, poller, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(poller), .stopping, "listener stopping");
                if (poller.h1) |*h1| doh_http1.finish(h1);
                if (poller.h2) |*h2| doh_http2.finish(h2);
            }
        }.f,
    ) catch platform.compat.process.terminateFailure();
}

fn timeoutReason(_: *RouterConn) stream_connection.StreamCloseReason {
    return .timeout;
}

fn timeoutLabel(_: *RouterConn) []const u8 {
    return "TLS handshake timeout";
}

fn driveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
    return switch (err) {
        error.QueueFull, error.QueueBudgetExceeded => .queue_full,
        error.SSLReadFailed, error.SSLWriteFailed => .protocol_error,
        else => .internal_error,
    };
}

const ROUTER_VTABLE = stream_connection.StreamConnectionVTable{
    .deinit = struct {
        fn f(_: *anyopaque, conn_ptr: *anyopaque) void {
            const conn: *RouterConn = @ptrCast(@alignCast(conn_ptr));
            stream_connection.destroy(conn);
        }
    }.f,
    .current_state = struct {
        fn f(_: *anyopaque, conn_ptr: *anyopaque) stream_connection.StreamConnectionState {
            const conn: *RouterConn = @ptrCast(@alignCast(conn_ptr));
            return .{
                .socket_fd = conn.tls_session.socket_fd,
                .peer_addr = conn.peer_addr,
                .interest = if (conn.closed.load(.acquire))
                    .none()
                else switch (conn.wait_io) {
                    .read => .readable(),
                    .write => .writable(),
                },
                .deadline_ns = conn.deadline_ns,
                .closed = conn.closed.load(.acquire),
            };
        }
    }.f,
    .drive_readable = struct {
        fn f(ctx: *anyopaque, conn_ptr: *anyopaque) anyerror!void {
            const loop: *StreamPoller = @ptrCast(@alignCast(ctx));
            const conn: *RouterConn = @ptrCast(@alignCast(conn_ptr));
            try routeConnection(loop, conn);
        }
    }.f,
    .drive_writable = struct {
        fn f(ctx: *anyopaque, conn_ptr: *anyopaque) anyerror!void {
            const loop: *StreamPoller = @ptrCast(@alignCast(ctx));
            const conn: *RouterConn = @ptrCast(@alignCast(conn_ptr));
            try routeConnection(loop, conn);
        }
    }.f,
    .start_close = struct {
        fn f(_: *anyopaque, conn_ptr: *anyopaque, _: stream_connection.StreamCloseReason) void {
            const conn: *RouterConn = @ptrCast(@alignCast(conn_ptr));
            conn.closed.store(true, .release);
        }
    }.f,
    .is_fully_drained = struct {
        fn f(_: *anyopaque, _: *anyopaque) bool {
            return true;
        }
    }.f,
};

pub fn run(
    runtime: *stream_runtime.Runtime,
    addr: dns_resolve.Address,
    listener_name: []const u8,
    startup_latch: *runtime_startup.StartupLatch,
    stream_pool: *StreamPool,
) !void {
    const server_sock = try stream_acceptor_runtime.createTcpServerSocket(addr, runtime.connections.limit);
    defer compat_socket.close(server_sock);
    const bound_addr = try dns_resolve.Address.fromSocket(server_sock);

    runtime_startup.notifyReady("listener.doh", startup_latch, "DoH", bound_addr, listener_name);
    const exit_reason = stream_acceptor_runtime.acceptIntoPollers(server_sock, runtime, stream_pool, "listener.doh", "DoH");

    _ = runtime.shutdown_state.requestStop();
    _ = runtime.shutdown_state.beginDraining();
    _ = runtime.shutdown_state.finish();
    if (exit_reason == .failed) return error.ListenerRuntimeFailed;
}
