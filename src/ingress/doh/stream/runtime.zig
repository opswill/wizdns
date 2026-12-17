// ingress/doh/stream/runtime.zig - DoH TCP/TLS/ALPN stream runtime composition.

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
const handoff = @import("handoff.zig");
const router = @import("router.zig");

const compat_socket = platform.compat.socket;
const StreamOwner = @import("../../../runtime/listener/stream_owner.zig").Owner;
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "listener.doh.stream";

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
    detaching: bool = false,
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

const RouterPoller = struct {
    allocator: std.mem.Allocator,
    runtime: *stream_runtime.Runtime,
    connections_index: ConnectionIndex,
    poller_id: usize,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    tls_ctx: *TLSContext,
    h1_target: ?*handoff.Target,
    h2_target: ?*handoff.Target,
    wakeup: *StreamOwner,
    incoming: IncomingQueue,
    incoming_drain: std.ArrayList(IncomingJob) = .empty,
    event_backend: StreamOwner = undefined,
    all_conns: @import("../../../runtime/intrusive_list.zig").List(RouterConn, "all_link") = .{},
    thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    stop_closed_once: bool = false,

    fn init(
        self: *RouterPoller,
        allocator: std.mem.Allocator,
        runtime: *stream_runtime.Runtime,
        poller_id: usize,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        tls_ctx: *TLSContext,
        h1_target: ?*handoff.Target,
        h2_target: ?*handoff.Target,
        incoming_storage: *IncomingQueue.Storage,
    ) !void {
        self.* = .{
            .allocator = allocator,
            .runtime = runtime,
            .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
            .poller_id = poller_id,
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .tls_ctx = tls_ctx,
            .h1_target = h1_target,
            .h2_target = h2_target,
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
        self.wakeup = &self.event_backend;
    }

    pub fn start(self: *RouterPoller) !void {
        self.thread = try runtime_threading.spawn(routerMain, .{self});
    }

    pub fn submitIncoming(self: *RouterPoller, job: IncomingJob) !void {
        switch (runtime_queue.pushAndWake(&self.incoming, job, self.wakeup)) {
            .queued => {},
            .full => return error.QueueFull,
        }
    }

    pub fn stop(self: *RouterPoller) void {
        self.stopping.store(true, .seq_cst);
        self.wakeup.trigger();
        if (self.thread) |t| t.join();
        self.thread = null;

        stream_acceptor_runtime.drainAcceptedQueue(&self.incoming);
        self.incoming.deinit();
        self.incoming_drain.deinit(self.allocator);
        self.event_backend.deinit();
    }
};

pub const RouterPool = struct {
    allocator: std.mem.Allocator,
    incoming_storage: IncomingQueue.Storage = undefined,
    pollers: []RouterPoller = &[_]RouterPoller{},
    rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn init(
        self: *RouterPool,
        allocator: std.mem.Allocator,
        runtime: *stream_runtime.Runtime,
        poller_count: usize,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        tls_ctx: *TLSContext,
        h1_target: ?*handoff.Target,
        h2_target: ?*handoff.Target,
    ) !void {
        self.* = .{ .allocator = allocator };
        self.incoming_storage = try IncomingQueue.Storage.init(allocator, runtime.connections.limit);
        errdefer self.incoming_storage.deinit();
        try runtime_poller_pool.initPollerPool(self, allocator, poller_count, .{
            .allocator = allocator,
            .runtime = runtime,
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .tls_ctx = tls_ctx,
            .h1_target = h1_target,
            .h2_target = h2_target,
            .incoming_storage = &self.incoming_storage,
        }, struct {
            fn f(poller: *RouterPoller, poller_id: usize, init_ctx: anytype) !void {
                try poller.init(
                    init_ctx.allocator,
                    init_ctx.runtime,
                    poller_id,
                    init_ctx.dispatcher,
                    init_ctx.listener_name,
                    init_ctx.tls_ctx,
                    init_ctx.h1_target,
                    init_ctx.h2_target,
                    init_ctx.incoming_storage,
                );
            }
        }.f);
    }

    pub fn stop(self: *RouterPool) void {
        runtime_poller_pool.stopPollerPool(self);
        self.incoming_storage.deinit();
    }

    pub fn queueStats(self: *RouterPool) QueueStatsPair {
        var stats: QueueStatsPair = .{};
        for (self.pollers) |*poller| {
            const incoming = poller.incoming.queueStats();
            stats.ingress.depth += incoming.depth;
            stats.ingress.peak += incoming.peak;
            stats.ingress.dropped += incoming.dropped;
            stats.ingress.max_len = incoming.max_len;
        }
        return stats;
    }

    pub fn submit(self: *RouterPool, job: IncomingJob) !void {
        try runtime_poller_pool.submitRoundRobinJob(self, job);
    }
};

fn processIncoming(loop: *RouterPoller) void {
    std.debug.assert(loop.incoming_drain.capacity != 0);
    loop.incoming_drain.items.len = loop.incoming.drainTo(loop.incoming_drain.allocatedSlice());
    for (loop.incoming_drain.items) |job| {
        const conn = RouterConn.init(loop.allocator, loop.dispatcher, loop.listener_name, loop.tls_ctx, job) catch |err| {
            compat_socket.close(job.sock);
            if (job.admission) |admission| admission.release();
            logger.err(SCOPE, "初始化 DoH stream router 连接失败: error={s}", .{@errorName(err)});
            continue;
        };
        stream_vtable_runtime.appendVTableConnection(RouterConn, loop, ROUTER_VTABLE, @ptrCast(loop), conn) catch |err| {
            logger.err(SCOPE, "注册 DoH stream router 连接失败: error={s}", .{@errorName(err)});
            stream_connection.destroy(conn);
            continue;
        };
    }
}

fn routeConnection(loop: *RouterPoller, conn: *RouterConn) !void {
    if (conn.detaching) {
        const fd = loop.event_backend.takeDetached(conn.slot_index.?) orelse return;
        std.debug.assert(fd == conn.tls_session.socket_fd);
        conn.socket_owned = true;
        stream_poller.removePollSlot(loop, conn);
        const route = router.routeAlpn(conn.tls_session.getSelectedAlpn());
        const target = (switch (route) {
            .http2 => loop.h2_target,
            .http1 => loop.h1_target,
        }) orelse return error.UnsupportedProtocol;
        const job = conn.handoffJob();
        errdefer handoff.cleanupConnectionJob(job, false);
        try target.submit(job);
        conn.closed.store(true, .release);
        return;
    }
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
    logger.debug(SCOPE, "TLS 握手完成，等待注销后移交: protocol=doh-stream poller={d}", .{loop.poller_id});
    try loop.event_backend.detach(conn.slot_index.?);
    conn.detaching = true;
    conn.wait_io = .read;
    conn.deadline_ns = null;
}

fn routerMain(loop: *RouterPoller) void {
    stream_runtime.runSharedPollerLoop(
        loop,
        SCOPE,
        "DoH-stream",
        struct {
            fn f(poller: *RouterPoller) void {
                processIncoming(poller);
                stream_vtable_runtime.expireVTableDeadlines(RouterConn, poller, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(poller), platform.compat.time.monotonicNs(), timeoutReason, timeoutLabel);
            }
        }.f,
        struct {
            fn f(poller: *RouterPoller) void {
                if (poller.stopping.load(.seq_cst) and !poller.stop_closed_once) {
                    stream_vtable_runtime.closeAllOpenVTableConnections(RouterConn, poller, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(poller), .stopping, "listener stopping");
                    poller.stop_closed_once = true;
                }
            }
        }.f,
        struct {
            fn f(poller: *RouterPoller) bool {
                return poller.stopping.load(.seq_cst) and poller.all_conns.len == 0 and poller.incoming.len() == 0;
            }
        }.f,
        struct {
            fn f(poller: *RouterPoller, _: u64) i32 {
                return if (poller.incoming.len() != 0) 0 else -1;
            }
        }.f,
        struct {
            fn f(poller: *RouterPoller) void {
                stream_vtable_runtime.handleAllVTablePollEvents(RouterConn, poller, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(poller), driveErrorReason);
            }
        }.f,
        struct {
            fn f(poller: *RouterPoller) void {
                stream_vtable_runtime.closeAllOpenVTableConnections(RouterConn, poller, SCOPE, "DoH-stream", ROUTER_VTABLE, @ptrCast(poller), .stopping, "listener stopping");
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
            const loop: *RouterPoller = @ptrCast(@alignCast(ctx));
            const conn: *RouterConn = @ptrCast(@alignCast(conn_ptr));
            try routeConnection(loop, conn);
        }
    }.f,
    .drive_writable = struct {
        fn f(ctx: *anyopaque, conn_ptr: *anyopaque) anyerror!void {
            const loop: *RouterPoller = @ptrCast(@alignCast(ctx));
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
    router_pool: *RouterPool,
) !void {
    const server_sock = try stream_acceptor_runtime.createTcpServerSocket(addr, runtime.connections.limit);
    defer compat_socket.close(server_sock);
    const bound_addr = try dns_resolve.Address.fromSocket(server_sock);

    runtime_startup.notifyReady("listener.doh", startup_latch, "DoH", bound_addr, listener_name);
    const exit_reason = stream_acceptor_runtime.acceptIntoPollers(server_sock, runtime, router_pool, "listener.doh", "DoH");

    _ = runtime.shutdown_state.requestStop();
    _ = runtime.shutdown_state.beginDraining();
    _ = runtime.shutdown_state.finish();
    if (exit_reason == .failed) return error.ListenerRuntimeFailed;
}
