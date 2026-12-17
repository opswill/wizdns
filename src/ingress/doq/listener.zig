// DNS-over-QUIC listener and per-connection query orchestration.

const std = @import("std");
const quic_streams = @import("../../runtime/listener/quic_streams.zig");
const intrusive_list = @import("../../runtime/intrusive_list.zig");
const Retirement = @import("../../runtime/listener/datagram_retirement.zig");
const query_mod = @import("../../query/mod.zig");
const config = @import("../../config/mod.zig");
const datagram_runtime = @import("../../runtime/listener/datagram_runtime.zig");
const quic_runtime = @import("../../transport/quic/runtime.zig");
const doq_wire = @import("../../wire/mod.zig").doq;
const response_body_mod = @import("../../runtime/response_body.zig");
const listener_limits = @import("../../runtime/limits.zig");
const lifecycle = @import("../../runtime/listener/lifecycle.zig");
const doq_callback_handlers = @import("callback_handlers.zig");
const doq_connection_factory = @import("connection_factory.zig");
const doq_connection_output = @import("connection_output.zig");
const doq_result = @import("../quic/result_mailbox.zig");
const doq_result_processor = @import("result_processor.zig");
const doq_request_flow = @import("request_flow.zig");
const doq_stream = @import("stream.zig");
const doq_tls = @import("tls_config.zig");
const quic_connection_loop = @import("../quic/connection_loop.zig");
const quic_limits = @import("../quic/limits.zig");
const quic_listener_runtime = @import("../quic/listener_runtime.zig");
const quic_metrics_runtime = @import("../quic/metrics_runtime.zig");

const platform = @import("../../platform/mod.zig");
const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;

const ngtcp2 = platform.bindings.quic;
const boringssl = platform.bindings.ssl;

const SCOPE = "listener.doq";
const ResponseBody = response_body_mod.ResponseBody;

//
// - QUIC/ngtcp2 的连接状态机必须由所属连接 owner 驱动。
// - dispatcher 上游查询优先走 query operation direct submit，连接 owner 负责：收包 -> 解析完整 DoQ message -> 提交 query -> 回收结果 -> queueResponse+flush。
// - 注意：异步回调线程绝不能触碰 ngtcp2/SSL 对象，只能生成响应 bytes 并投递结果。

const DoqMailboxEvent = doq_result.Mailbox.Message;
const DoqResultQueue = doq_result.Mailbox;
const ListenerStats = struct {
    accepted: usize = 0,
    live_peak: usize = 0,
    requests_total: usize = 0,
};
const DoqResultCtx = struct {
    quic_memory: *@import("../../runtime/native_memory.zig").Memory,
    stream_storage: *quic_streams.Storage(DoqStreamState),
    runtime: *datagram_runtime.Runtime,
    results: *DoqResultQueue,
    wakeup: *@import("../quic/connection_owner.zig").Loop,
};
const MetricsRuntimeCtx = quic_metrics_runtime.RuntimeCtx(DoqResultQueue, doq_stream.StreamState);
const DoqHandlers = doq_callback_handlers.Handlers(Connection);

const LoopCtx = struct {
    sender: *@import("../quic/send_queue.zig").Queue.Endpoint,
    retry_secret: [32]u8,
    runtime: *datagram_runtime.Runtime,
    local_addr: dns_resolve.Address,
    ssl_ctx: *boringssl.SSL_CTX,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    allocator: std.mem.Allocator,
    retirements: *Retirement.Queue(Connection),
    dirty_conns: *intrusive_list.List(Connection, "dirty_link"),
    result_ctx: *DoqResultCtx,
    results: *DoqResultQueue,
    stats: *ListenerStats,
};

const RequestFlow = doq_request_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const Connection = DoqConnection;
    pub const StreamState = DoqStreamState;

    pub fn ensureStream(conn: *DoqConnection, stream_id: i64) !*DoqStreamState {
        return conn.ensureStream(stream_id);
    }

    pub fn emitCompletion(
        conn: *DoqConnection,
        st: *DoqStreamState,
        request_id: [8]u8,
        generation: u64,
        completion: @import("../../upstream/async_operation.zig").UpstreamCompletion,
    ) void {
        var receiver = st.receiver.?;
        st.receiver = null;
        defer receiver.deinit();
        const published = receiver.complete(.{
            .conn = conn,
            .stream_id = st.stream_id,
            .request_id = request_id,
            .upstream = .{
                .generation = generation,
                .completion = completion,
            },
        }, conn.result_ctx.wakeup) catch platform.compat.process.terminateFailure();
        switch (published) {
            .published => |wake_error| if (wake_error != null) platform.compat.process.terminateFailure(),
            .ignored => {
                var discarded = completion;
                discarded.deinit();
            },
        }
    }
});

const connection_routes = @import("../quic/connection_routes.zig");
const Routes = connection_routes.Routes(Connection);
const Connections = Routes.Owner;
const StreamState = doq_stream.StreamState;
const PacketIngress = quic_connection_loop.PacketIngress(Connection, LoopCtx, Connections, SCOPE, "doq", newConnectionFromPacket);

const StreamMap = quic_streams.Index(StreamState);

const Connection = struct {
    allocator: std.mem.Allocator,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,

    result_ctx: *DoqResultCtx,
    stats: *ListenerStats,
    // Each completion keeps its pending job until the listener consumes it.
    pending_jobs: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    dirty_conns: *intrusive_list.List(Connection, "dirty_link"),
    dirty_queued: bool = false,
    dirty_link: intrusive_list.Link(@This()) = .{},
    retirement_next: ?*Connection = null,
    retirement_queue: ?*Retirement.Queue(Connection) = null,
    write_wait_queued: bool = false,
    write_wait_prev: ?*@This() = null,
    write_wait_next: ?*@This() = null,
    pending_packet: quic_runtime.PendingPacket = .{},

    routes: *Routes,
    route: connection_routes.Lease,

    conn: *ngtcp2.Connection,
    ssl: *boringssl.SSL,
    sender: *@import("../quic/send_queue.zig").Queue.Endpoint,

    path_storage: ngtcp2.PathStorage,
    local_addr: compat_socket.sockaddr_storage,
    local_len: compat_socket.socklen_t,
    remote_addr: compat_socket.sockaddr_storage,
    remote_len: compat_socket.socklen_t,

    conn_ref: ngtcp2.c.ngtcp2_crypto_conn_ref = undefined,

    // 连接上“我们发出去的 CID” 与 “初始客户端 DCID”
    server_scid: ngtcp2.ConnectionID,
    initial_dcid: ngtcp2.ConnectionID,

    streams: StreamMap,
    pending_output: intrusive_list.List(StreamState, "output_link") = .{},

    closed: bool = false,
    close_error: ?ngtcp2.c.ngtcp2_ccerr = null,
    deadline_link: @import("../../runtime/intrusive_deadline_queue.zig").Node(@This()) = .{},

    pub fn handleExpiry(self: *Connection, ts: ngtcp2.c.ngtcp2_tstamp) !void {
        // ngtcp2 需要应用层驱动定时器（PTO/丢包探测等）。
        // 如果不调用 handle_expiry，在某些丢包/乱序/无入包的场景下可能无法推进重传，
        // 表现为请求超时、对端取消 stream。
        try quic_runtime.handleConnectionExpiry(self, SCOPE, "DoQ", ts);
    }

    pub fn markClosed(self: *Connection) void {
        if (self.closed) return;
        self.closed = true;
        if (self.retirement_queue) |queue| queue.append(self);
        self.pending_packet = .{};
        var it = self.streams.iterator();
        while (it.next()) |state| {
            doq_connection_output.forgetPendingOutput(self, state);
            if (state.processing) state.operation.cancel();
        }
    }

    pub fn deinit(self: *Connection) void {
        std.debug.assert(!self.dirty_queued and self.pending_output.len == 0);
        const routes = self.routes;
        const route = self.route;
        defer routes.release(route) catch platform.compat.process.terminateFailure();
        routes.retire(route) catch platform.compat.process.terminateFailure();
        // 先销毁协议连接，避免它继续持有 stream state 指针。
        ngtcp2.conn_del(self.conn);

        self.streams.deinit();

        boringssl.SSL_free(self.ssl);
        self.allocator.destroy(self);
    }

    fn ensureStream(self: *Connection, stream_id: i64) !*StreamState {
        return self.streams.acquire(self, stream_id);
    }

    pub fn queueResponseBody(self: *Connection, st: *StreamState, body: *ResponseBody) !void {
        try doq_connection_output.queueResponseBody(self, st, body);
    }

    pub fn dropStream(self: *Connection, stream_id: i64) !void {
        if (self.streams.get(stream_id)) |st| st.responded = true;
        try quic_runtime.checkStreamOperationResult(
            ngtcp2.conn_shutdown_stream_write(self.conn, 0, stream_id, doq_wire.REQUEST_CANCELLED),
            .quic,
        );
        self.requestFlush();
    }

    pub fn requestFlush(self: *Connection) void {
        quic_connection_loop.requestFlush(self);
    }

    pub fn removeStream(self: *Connection, stream_id: i64) void {
        if (self.streams.remove(stream_id)) |state| {
            doq_connection_output.forgetPendingOutput(self, state);
            self.streams.storage.release(state);
        }
    }

    pub fn tryStartPendingJob(self: *Connection) !void {
        try self.result_ctx.runtime.tryAdmitInflightQuery();
        _ = self.pending_jobs.fetchAdd(1, .monotonic);
    }

    pub fn finishPendingJob(self: *Connection) void {
        _ = self.pending_jobs.fetchSub(1, .monotonic);
        self.result_ctx.runtime.finishInflightQuery();
    }

    pub fn recvStreamData(
        self: *Connection,
        stream_id: i64,
        data: []const u8,
        fin: bool,
    ) !void {
        try RequestFlow.recvStreamData(self, stream_id, data, fin);
    }
};

const DoqConnection = Connection;
const DoqStreamState = StreamState;
const DoqRoutes = Routes;
const DoqStreamMap = StreamMap;
const DoqHandlersType = DoqHandlers;
const DoqResultCtxType = DoqResultCtx;
const DoqResultQueueType = DoqResultQueue;
const DoqListenerStatsType = ListenerStats;
const DoqLoopCtxType = LoopCtx;
const DoqMetricsRuntimeCtxType = MetricsRuntimeCtx;

const ConnectionFactory = doq_connection_factory.Handler(struct {
    pub const scope = SCOPE;
    pub const max_idle_timeout = quic_limits.MAX_IDLE_TIMEOUT_NS;
    pub const Connection = DoqConnection;
    pub const Routes = DoqRoutes;
    pub const StreamMap = DoqStreamMap;
    pub const Handlers = DoqHandlersType;
    pub const ResultCtx = DoqResultCtxType;
    pub const ListenerStats = DoqListenerStatsType;
});

fn newConnectionFromPacket(
    ctx: *const LoopCtx,
    conns: *Connections,
    route: connection_routes.Lease,
    peer_storage: compat_socket.sockaddr_storage,
    peer_len: compat_socket.socklen_t,
    wire_dcid: ngtcp2.ConnectionID,
    client_scid: ngtcp2.ConnectionID,
    retry: ?quic_runtime.ValidatedRetry,
) !*Connection {
    return ConnectionFactory.create(
        ctx.allocator,
        ctx.sender,
        ctx.local_addr.storage,
        ctx.local_addr.len,
        peer_storage,
        peer_len,
        wire_dcid,
        client_scid,
        retry,
        ctx.ssl_ctx,
        ctx.dispatcher,
        ctx.listener_name,
        conns.routes,
        route,
        ctx.result_ctx,
        ctx.stats,
        ctx.dirty_conns,
    );
}

pub fn run(
    addr: dns_resolve.Address,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    context: *lifecycle.Context,
    tls_config: config.types.ListenerTLSConfig,
    runtime_core: listener_limits.ListenerRuntime,
    allocator: std.mem.Allocator,
) !void {
    try quic_listener_runtime.run(struct {
        pub const scope = SCOPE;
        pub const protocol = "doq";
        pub const display_protocol = "DoQ";
        pub const Connection = DoqConnection;
        pub const LoopCtx = DoqLoopCtxType;
        pub const Routes = DoqRoutes;
        pub const ResultQueue = DoqResultQueueType;
        pub const MailboxEvent = DoqMailboxEvent;
        pub const StreamState = DoqStreamState;
        pub const ResultCtx = DoqResultCtxType;
        pub const ListenerStats = DoqListenerStatsType;
        pub const MetricsRuntimeCtx = DoqMetricsRuntimeCtxType;
        pub const makeServerSslCtx = doq_tls.makeServerSslCtx;
        pub const processInboundPacket = PacketIngress.processInboundPacket;
        pub const deinitConnection = quic_connection_loop.deinitConnection;

        pub fn processResults(drained: []MailboxEvent) void {
            doq_result_processor.processResults(DoqConnection, drained);
        }

        pub fn flushConnection(conn: *DoqConnection) void {
            quic_connection_loop.flushConnection(scope, protocol, doq_connection_output.flush, conn);
        }
    }, .{
        .addr = addr,
        .dispatcher = dispatcher,
        .listener_name = listener_name,
        .startup_latch = context.startup_latch,
        .stop = context.stop_source,
        .queries = context.queries,
        .connections = context.connections,
        .report_query_capacity = context.report_query_capacity,
        .tls_config = tls_config,
        .runtime_budget = runtime_core,
        .allocator = allocator,
    });
}
