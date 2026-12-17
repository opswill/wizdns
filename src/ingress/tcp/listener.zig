// ingress/tcp/listener.zig - 传统 DNS over TCP 监听器

const std = @import("std");
const query_mod = @import("../../query/mod.zig");
const query_operation = @import("../../query/operation.zig");
const upstream_operation = @import("../../upstream/async_operation.zig");
const metrics_registry = @import("../../observability/metrics_registry.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const logger = @import("../../observability/logger.zig");
const shared_queue = @import("../../runtime/shared_queue.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const dns_stream_metrics = @import("../dns_stream/runtime_metrics.zig");
const dns_stream_query_flow = @import("../dns_stream/query_flow.zig");
const dns_stream_vtable = @import("../dns_stream/vtable.zig");
const dns_stream_listener = @import("../dns_stream/length_prefixed.zig");
const dns_stream_poller_pool = @import("../dns_stream/poller_pool.zig");
const dns_stream_poller_state = @import("../dns_stream/poller_state.zig");
const listener_limits = @import("../../runtime/limits.zig");
const response_body_mod = @import("../../runtime/response_body.zig");
const stream_io = @import("../../transport/io/stream.zig");
const lifecycle = @import("../../runtime/listener/lifecycle.zig");
const stream_acceptor = @import("../../runtime/listener/stream_acceptor.zig");
const stream_connection = @import("../../runtime/listener/stream_connection.zig");
const stream_runtime = @import("../../runtime/listener/stream_runtime.zig");
const stream_vtable_runtime = @import("../../runtime/listener/stream_vtable_runtime.zig");
const platform = @import("../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const compat_time = platform.compat.time;
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "listener.tcp";

const IncomingQueue = shared_queue.Queue(stream_acceptor.AcceptedConnectionJob);

const Phase = enum {
    reading_len,
    reading_body,
    waiting_query,
    writing,
};

const ResponseBody = response_body_mod.ResponseBody;

const AsyncResultEvent = struct {
    conn: *Connection,
    generation: u64,
    completion: upstream_operation.UpstreamCompletion,
};

const ResultQueue = @import("../../runtime/owner_mailbox.zig").Mailbox(noreturn, noreturn, AsyncResultEvent, void);
const MailboxEvent = ResultQueue.Message;

const Connection = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    poller: *Poller,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    socket_fd: compat_socket.socket_t,
    socket_owned: bool = true,
    admission: ?*@import("../../runtime/capacity.zig").Capacity = null,
    peer_addr: dns_resolve.Address,
    phase: Phase = .reading_len,
    slot_index: ?usize = null,
    all_link: @import("../../runtime/intrusive_list.zig").Link(@This()) = .{},
    deadline_ns: ?u64 = null,
    wait_write: bool = false,

    input: dns_stream_listener.Input = .{},
    len_buf: [2]u8 = @splat(0),
    len_off: usize = 0,
    query_len: usize = 0,
    query_off: usize = 0,
    query_buf: ?[]u8 = null,

    response_prefix: [2]u8 = @splat(0),
    response_prefix_off: usize = 0,
    response_body_owner: ResponseBody = .empty,
    response_body: []const u8 = &[_]u8{},
    response_body_off: usize = 0,

    current_request_id: [8]u8 = @splat(0),
    request_count: usize = 0,
    operation: query_operation.Operation = query_operation.Operation.init(),

    receiver: ?ResultQueue.Receiver = null,
    query_refs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    reaped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn init(
        allocator: std.mem.Allocator,
        poller: *Poller,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        sock: compat_socket.socket_t,
        peer_addr: dns_resolve.Address,
    ) !*Connection {
        const self = try allocator.create(Connection);
        self.* = .{
            .io = poller.io,
            .allocator = allocator,
            .poller = poller,
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .socket_fd = sock,
            .peer_addr = peer_addr,
            .deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS),
        };
        return self;
    }

    pub fn deinitResources(self: *Connection) void {
        std.debug.assert(self.receiver == null);
        if (self.query_buf) |buf| {
            self.allocator.free(buf);
            self.query_buf = null;
        }
        self.operation.deinit();
        self.cleanupResponse();
        if (self.socket_owned) {
            compat_socket.close(self.socket_fd);
            self.socket_owned = false;
        }
    }

    pub fn cleanupResponse(self: *Connection) void {
        self.response_body_owner.deinit();
        self.response_body = &[_]u8{};
        self.response_body_off = 0;
        self.response_prefix_off = 0;
    }

    pub fn setReadInterest(self: *Connection) void {
        self.wait_write = false;
    }

    pub fn setWriteInterest(self: *Connection) void {
        self.wait_write = true;
    }
};

const PollerStats = runtime_common.stream_stats.StreamPollerStats;

const QueryFlow = dns_stream_query_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const protocol_log = "tcp";
    pub const Poller = TcpPoller;
    pub const Conn = Connection;
    pub const Address = dns_resolve;
    pub const ResultEvent = AsyncResultEvent;

    pub const driveResponse = tcpDriveWritable;
    pub const appendCompletion = appendAsyncCompletion;
    pub const updatePollRegistration = listenerUpdatePollRegistration;
    pub const closeConnection = listenerCloseConnection;
    pub const finalizeClosedConnection = listenerFinalizeClosedConnection;
});

const TCP_STREAM_VTABLE = dns_stream_vtable.make(struct {
    pub const Poller = TcpPoller;
    pub const Conn = Connection;
    pub fn deinitConnection(conn: *Connection) void {
        stream_connection.destroy(conn);
    }

    pub fn currentState(conn: *Connection) stream_connection.StreamConnectionState {
        return .{
            .socket_fd = conn.socket_fd,
            .peer_addr = conn.peer_addr,
            .interest = switch (conn.phase) {
                .reading_len, .reading_body => if (conn.wait_write) .writable() else .readable(),
                .waiting_query => .none(),
                .writing => if (conn.wait_write) .writable() else .readable(),
            },
            .deadline_ns = conn.deadline_ns,
            .closed = conn.closed.load(.acquire),
        };
    }

    pub fn driveReadable(poller: *TcpPoller, conn: *Connection) void {
        tcpDriveReadable(poller, conn);
    }

    pub fn driveWritable(poller: *TcpPoller, conn: *Connection) void {
        tcpDriveWritable(poller, conn);
    }

    pub fn startClose(poller: *TcpPoller, conn: *Connection, reason: stream_connection.StreamCloseReason) void {
        if (!conn.closed.swap(true, .acq_rel)) {
            poller.stats.noteClose(reason, conn.request_count);
            if (metrics_registry.metricsCollector()) |collector| {
                collector.noteConnectionClosed(conn.listener_name, metrics_lib.ListenerCloseReason.fromStreamReason(reason));
            }
        }
        conn.operation.cancel();
        conn.deadline_ns = null;
        conn.cleanupResponse();
    }

    pub fn isFullyDrained(conn: *Connection) bool {
        return conn.closed.load(.acquire) and conn.query_refs.load(.acquire) == 0;
    }
});

const Poller = dns_stream_poller_state.Poller(struct {
    pub const has_tls_ctx = false;
    pub const StreamRuntime = stream_runtime.Runtime;
    pub const Dispatcher = query_mod.Dispatcher;
    pub const Conn = Connection;
    pub const InQueue = IncomingQueue;
    pub const ResQueue = ResultQueue;
    pub const MboxEvent = MailboxEvent;
    pub const AsyncEvent = AsyncResultEvent;
    pub const Stats = PollerStats;

    pub const runMain = pollerMain;

    pub fn drainIncomingQueue(queue: *IncomingQueue) void {
        stream_acceptor.drainAcceptedQueue(queue);
    }
});
const TcpPoller = Poller;

const PollerPool = dns_stream_poller_pool.Pool(Poller, stream_acceptor.AcceptedConnectionJob);
const MetricsRuntimeCtx = dns_stream_metrics.RuntimeContext(PollerPool);

pub fn run(
    addr: dns_resolve.Address,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    context: *lifecycle.Context,
    runtime_core: listener_limits.ListenerRuntime,
    allocator: std.mem.Allocator,
) !void {
    const runtime_budget = runtime_core;
    var runtime = try stream_runtime.Runtime.init(allocator, .{
        .poller_count = runtime_budget.workers,
    }, context.connections);
    defer runtime.deinit();
    runtime.configureAdmissionBudget(context.queries, (2 * runtime_budget.capacity));
    runtime.runtime_metrics.report_query_capacity = context.report_query_capacity;
    var metrics_runtime_ctx = MetricsRuntimeCtx{
        .runtime = &runtime,
    };
    const runtime_metrics_collector = metrics_registry.metricsCollector();
    defer if (runtime_metrics_collector) |collector| collector.detachListenerRuntime(listener_name, @ptrCast(&metrics_runtime_ctx));

    const RunInitCtx = struct {
        allocator: std.mem.Allocator,
        runtime: *stream_runtime.Runtime,
        runtime_budget: listener_limits.ListenerRuntime,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        metrics_runtime_ctx: *MetricsRuntimeCtx,
        metrics_collector: ?*metrics_lib.MetricsCollector,

        pub fn beforeStop(self: @This()) void {
            if (self.metrics_collector) |collector| {
                collector.detachListenerRuntime(self.listener_name, @ptrCast(self.metrics_runtime_ctx));
            }
            self.metrics_runtime_ctx.poller_pool = null;
        }
    };

    try stream_runtime.runPollerPoolRuntime(PollerPool, &runtime, SCOPE, "TCP", addr, listener_name, context.startup_latch, RunInitCtx{
        .allocator = allocator,
        .runtime = &runtime,
        .runtime_budget = runtime_budget,
        .dispatcher = dispatcher,
        .listener_name = listener_name,
        .metrics_runtime_ctx = &metrics_runtime_ctx,
        .metrics_collector = runtime_metrics_collector,
    }, struct {
        fn f(pool: *PollerPool, init_ctx: RunInitCtx) !void {
            try pool.init(init_ctx.allocator, init_ctx.runtime, init_ctx.runtime_budget, init_ctx.dispatcher, init_ctx.listener_name, {});
            init_ctx.metrics_runtime_ctx.poller_pool = pool;
            if (init_ctx.metrics_collector) |collector| {
                collector.attachListenerRuntime(init_ctx.listener_name, @ptrCast(init_ctx.metrics_runtime_ctx), MetricsRuntimeCtx.snapshot);
            }
        }
    }.f);
}

fn pollerMain(poller: *Poller) void {
    stream_runtime.runSharedPollerLoop(
        poller,
        SCOPE,
        "TCP",
        struct {
            fn f(loop: *Poller) void {
                processIncoming(loop);
                processReadyResults(loop);
                stream_vtable_runtime.expireVTableDeadlines(Connection, loop, SCOPE, "TCP", TCP_STREAM_VTABLE, @ptrCast(loop), compat_time.monotonicNs(), timeoutReason, timeoutReasonLabel);
            }
        }.f,
        struct {
            fn f(loop: *Poller) void {
                if (loop.stopping.load(.seq_cst) and !loop.stop_closed_once) {
                    loop.results.requestStop(&loop.event_backend.loop) catch platform.compat.process.terminateFailure();
                    closeAllOpenConnections(loop);
                    loop.stop_closed_once = true;
                }
            }
        }.f,
        struct {
            fn f(loop: *Poller) bool {
                return loop.stopping.load(.seq_cst) and loop.all_conns.len == 0 and loop.incoming.len() == 0 and loop.results.state().live == 0;
            }
        }.f,
        struct {
            fn f(loop: *Poller, _: u64) i32 {
                if (loop.incoming.len() != 0 or loop.results.hasPending()) return 0;
                return -1;
            }
        }.f,
        struct {
            fn f(loop: *Poller) void {
                stream_vtable_runtime.handleAllVTablePollEvents(Connection, loop, SCOPE, "TCP", TCP_STREAM_VTABLE, @ptrCast(loop), driveErrorReason);
            }
        }.f,
        struct {
            fn f(loop: *Poller) void {
                closeAllOpenConnections(loop);
                processReadyResults(loop);
                runtime_common.stream_stats.logStreamPollerStats(SCOPE, "TCP", loop.poller_id, &loop.stats);
            }
        }.f,
    ) catch platform.compat.process.terminateFailure();
}

fn processIncoming(poller: *Poller) void {
    stream_acceptor.processIncomingAccepted(
        poller,
        &poller.incoming,
        &poller.incoming_drain,
        initIncomingConnection,
        appendIncomingConnection,
        stream_connection.destroy,
    );
}

fn processReadyResults(poller: *Poller) void {
    QueryFlow.processReadyResults(poller);
}

fn tcpDriveReadable(poller: *Poller, conn: *Connection) void {
    driveReadable(poller, conn);
}

fn tcpDriveWritable(poller: *Poller, conn: *Connection) void {
    driveWritable(poller, conn);
}

fn driveReadable(poller: *Poller, conn: *Connection) void {
    for (0..platform.compat.events.MAX_BATCH_EVENTS) |_| {
        const submitted = dns_stream_listener.driveLengthPrefixedReadable(Poller, Connection, poller, conn, plainRead, submitQuery, updatePollRegistration, closeConnection);
        if (!submitted or !runtime_common.stream_poller.hasLiveConnPointer(poller, conn)) return;
        if (!conn.closed.load(.acquire) and conn.phase == .writing) driveWritable(poller, conn);
        if (!runtime_common.stream_poller.hasLiveConnPointer(poller, conn)) return;
        if (conn.closed.load(.acquire) or conn.phase != .reading_len or !conn.input.hasBuffered()) return;
    }
}

fn driveWritable(poller: *Poller, conn: *Connection) void {
    dns_stream_listener.driveLengthPrefixedWritable(Poller, Connection, poller, conn, SCOPE, "tcp", plainWrite, updatePollRegistration, closeConnection);
}

fn plainRead(conn: *Connection, buf: []u8) !usize {
    return compat_net.recv(conn.socket_fd, buf, 0);
}

fn plainWrite(conn: *Connection, buf: []const u8) !usize {
    return compat_net.send(conn.socket_fd, buf, 0);
}

fn submitQuery(poller: *Poller, conn: *Connection) void {
    QueryFlow.submitQuery(poller, conn);
}

fn appendAsyncCompletion(conn: *Connection, generation: u64, completion: upstream_operation.UpstreamCompletion) void {
    conn.poller.enqueueResult(.{ .conn = conn, .generation = generation, .completion = completion });
}

fn closeConnection(poller: *Poller, conn: *Connection, close_reason: stream_connection.StreamCloseReason, reason: []const u8) void {
    stream_vtable_runtime.closeVTableConnection(Connection, poller, SCOPE, "TCP", TCP_STREAM_VTABLE, @ptrCast(poller), conn, close_reason, reason);
}

fn closeAllOpenConnections(poller: *Poller) void {
    stream_vtable_runtime.closeAllOpenVTableConnections(Connection, poller, SCOPE, "TCP", TCP_STREAM_VTABLE, @ptrCast(poller), .stopping, "listener stopping");
}

fn finalizeClosedConnection(poller: *Poller, conn: *Connection) void {
    stream_vtable_runtime.finalizeVTableConnection(Connection, poller, TCP_STREAM_VTABLE, @ptrCast(poller), conn);
}

fn appendConnection(poller: *Poller, conn: *Connection) !void {
    try stream_vtable_runtime.appendVTableConnection(Connection, poller, TCP_STREAM_VTABLE, @ptrCast(poller), conn);
}

fn updatePollRegistration(poller: *Poller, conn: *Connection) !void {
    try stream_vtable_runtime.refreshVTablePollRegistration(Connection, poller, TCP_STREAM_VTABLE, @ptrCast(poller), conn);
    if (conn.phase == .reading_len and conn.input.hasBuffered()) try poller.event_backend.requestWork(conn.slot_index.?);
}

fn initIncomingConnection(poller: *Poller, job: stream_acceptor.AcceptedConnectionJob) !*Connection {
    const conn = Connection.init(poller.allocator, poller, poller.dispatcher, poller.listener_name, job.sock, job.peer_addr) catch |err| {
        logger.err(SCOPE, "分配连接状态失败: protocol=tcp error={s}", .{@errorName(err)});
        compat_socket.close(job.sock);
        return err;
    };
    conn.admission = job.admission;
    return conn;
}

fn appendIncomingConnection(poller: *Poller, conn: *Connection) !void {
    appendConnection(poller, conn) catch |err| {
        logger.err(SCOPE, "注册连接失败: protocol=tcp error={s}", .{@errorName(err)});
        return err;
    };

    poller.stats.noteAccepted(poller.all_conns.len);
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteConnectionAccepted(conn.listener_name);
    }
    runtime_common.peer_log.logConnectionOpened(SCOPE, "TCP", conn.peer_addr);
}

fn listenerUpdatePollRegistration(poller: *Poller, conn: *Connection) !void {
    try updatePollRegistration(poller, conn);
}

fn listenerCloseConnection(poller: *Poller, conn: *Connection, close_reason: stream_connection.StreamCloseReason, reason: []const u8) void {
    closeConnection(poller, conn, close_reason, reason);
}

fn listenerFinalizeClosedConnection(poller: *Poller, conn: *Connection) void {
    finalizeClosedConnection(poller, conn);
}

fn timeoutReason(_: *Connection) stream_connection.StreamCloseReason {
    return .timeout;
}

fn timeoutReasonLabel(_: *Connection) []const u8 {
    return "连接超时";
}

fn driveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
    return switch (err) {
        error.EndOfStream => .peer_eof,
        else => .internal_error,
    };
}
