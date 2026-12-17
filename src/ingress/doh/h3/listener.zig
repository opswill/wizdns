// DNS-over-HTTPS/3 listener and per-connection query orchestration.

const std = @import("std");
const quic_streams = @import("../../../runtime/listener/quic_streams.zig");
const intrusive_list = @import("../../../runtime/intrusive_list.zig");
const Retirement = @import("../../../runtime/listener/datagram_retirement.zig");
const query_mod = @import("../../../query/mod.zig");
const logger = @import("../../../observability/logger.zig");
const config = @import("../../../config/mod.zig");
const datagram_runtime = @import("../../../runtime/listener/datagram_runtime.zig");
const quic_runtime = @import("../../../transport/quic/runtime.zig");
const listener_limits = @import("../../../runtime/limits.zig");
const lifecycle = @import("../../../runtime/listener/lifecycle.zig");
const async_query_types = @import("../../../runtime/async_query_types.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const mailbox = @import("../../quic/result_mailbox.zig");
const callback_handlers = @import("callbacks.zig");
const callback_guards = @import("../../quic/callback_guards.zig");
const connection_flush = @import("connection_flush.zig");
const h3_connection = @import("connection.zig");
const request_flow_mod = @import("request_flow.zig");
const response_submit = @import("response_submit.zig");
const result_processor = @import("result_processor.zig");
const stream_state = @import("stream_state.zig");
const tls_mod = @import("tls.zig");
const quic_connection_loop = @import("../../quic/connection_loop.zig");
const quic_limits = @import("../../quic/limits.zig");
const quic_listener_runtime = @import("../../quic/listener_runtime.zig");
const quic_metrics_runtime = @import("../../quic/metrics_runtime.zig");

const platform = @import("../../../platform/mod.zig");
const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;

const ngtcp2 = platform.bindings.quic;
const nghttp3 = platform.bindings.http3;
const boringssl = platform.bindings.ssl;

const SCOPE = "listener.doh3";

// - QUIC/H3 状态机必须由 listener 线程单线程驱动。
// - dispatcher 上游查询优先走 query operation direct submit；异步回调线程只产出 DNS response bytes，listener 线程回收结果后再调用 nghttp3 提交响应。

const ListenerStats = struct {
    accepted: usize = 0,
    live_peak: usize = 0,
    requests_total: usize = 0,
};

const Doh3MailboxEvent = mailbox.Mailbox.Message;
const Doh3QueryResult = mailbox.Result;
const Doh3ResultQueue = mailbox.Mailbox;
const Doh3ResultCtx = struct {
    quic_memory: *@import("../../../runtime/native_memory.zig").Memory,
    stream_storage: *quic_streams.Storage(StreamState),
    runtime: *datagram_runtime.Runtime,
    results: *Doh3ResultQueue,
    wakeup: *@import("../../quic/connection_owner.zig").Loop,
};
const MetricsRuntimeCtx = quic_metrics_runtime.RuntimeCtx(Doh3ResultQueue, stream_state.StreamState);
const H3Handlers = callback_handlers.Handlers(Connection);

const LoopCtx = struct {
    sender: *@import("../../quic/send_queue.zig").Queue.Endpoint,
    retry_secret: [32]u8,
    runtime: *datagram_runtime.Runtime,
    local_addr: dns_resolve.Address,
    ssl_ctx: *boringssl.SSL_CTX,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    allocator: std.mem.Allocator,
    retirements: *Retirement.Queue(Connection),
    dirty_conns: *intrusive_list.List(Connection, "dirty_link"),
    result_ctx: *Doh3ResultCtx,
    results: *Doh3ResultQueue,
    stats: *ListenerStats,
};

const AsyncSubmitCtx = struct {
    pub const InlineResultCtx = struct {
        conn: *Connection,
        st: *StreamState,
        request_id: [8]u8,
        result: ?Doh3QueryResult = null,
    };

    pub fn onUpstreamCompletion(
        ctx_ptr: *anyopaque,
        op: *@import("../request/execute.zig").PendingOp,
        generation: u64,
        completion: @import("../../../upstream/async_operation.zig").UpstreamCompletion,
    ) void {
        const st: *StreamState = @ptrCast(@alignCast(ctx_ptr));
        const conn: *Connection = @ptrCast(@alignCast(st.conn));
        const request_id = st.request_id orelse @as([8]u8, @splat(0));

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
                .doh_op = @ptrCast(op),
            },
        }, conn.result_ctx.wakeup) catch platform.compat.process.terminateFailure();
        switch (published) {
            .published => |wake_error| if (wake_error != null) platform.compat.process.terminateFailure(),
            .ignored => op.discardOnOwner(completion),
        }
    }

    pub fn onInlineResult(ctx_ptr: *anyopaque, result_in: async_query_types.AsyncQueryResult) void {
        const ctx: *InlineResultCtx = @ptrCast(@alignCast(ctx_ptr));
        var result = result_in;
        defer result.deinit();

        ctx.result = resultFrom(ctx.conn, ctx.st, ctx.request_id, &result);
    }

    pub fn resultFrom(conn: *Connection, st: *StreamState, request_id: [8]u8, result: *async_query_types.AsyncQueryResult) Doh3QueryResult {
        switch (result.kind) {
            .ok => return .{
                .conn = conn,
                .stream_id = st.stream_id,
                .request_id = request_id,
                .outcome = .ok,
                .response_body = result.moveBody(),
            },
            .drop => return .{
                .conn = conn,
                .stream_id = st.stream_id,
                .request_id = request_id,
                .outcome = .drop,
            },
            .failed => {
                const outcome: mailbox.Outcome = if (result.err) |err|
                    if (err == error.Canceled) .drop else .upstream_failure
                else
                    .upstream_failure;
                if (outcome == .upstream_failure) {
                    if (runtime_common.query_result.buildServfailBody(conn.allocator, result.input_query)) |body| {
                        return .{
                            .conn = conn,
                            .stream_id = st.stream_id,
                            .request_id = request_id,
                            .outcome = .ok,
                            .response_body = body,
                        };
                    }
                }
                return .{
                    .conn = conn,
                    .stream_id = st.stream_id,
                    .request_id = request_id,
                    .outcome = outcome,
                };
            },
        }
    }
};
const RequestFlow = request_flow_mod.Handler(struct {
    pub const scope = SCOPE;
    pub const onUpstreamCompletion = AsyncSubmitCtx.onUpstreamCompletion;
    pub const InlineResultCtx = AsyncSubmitCtx.InlineResultCtx;
    pub const onInlineResult = AsyncSubmitCtx.onInlineResult;
    pub fn applyInlineResult(result_in: Doh3QueryResult) void {
        var result = result_in;
        result_processor.processResult(Connection, AsyncSubmitCtx.resultFrom, &result);
    }
});

const connection_routes = @import("../../quic/connection_routes.zig");
const Routes = connection_routes.Routes(Connection);
const Connections = Routes.Owner;
const StreamState = stream_state.StreamState;
const PacketIngress = quic_connection_loop.PacketIngress(Connection, LoopCtx, Connections, SCOPE, "doh3", newConnectionFromPacket);

const Connection = struct {
    allocator: std.mem.Allocator,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,

    result_ctx: *Doh3ResultCtx,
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
    h3: *nghttp3.Connection,
    ssl: *boringssl.SSL,
    sender: *@import("../../quic/send_queue.zig").Queue.Endpoint,

    path_storage: ngtcp2.PathStorage,
    local_addr: compat_socket.sockaddr_storage,
    local_len: compat_socket.socklen_t,
    remote_addr: compat_socket.sockaddr_storage,
    remote_len: compat_socket.socklen_t,

    conn_ref: ngtcp2.c.ngtcp2_crypto_conn_ref = undefined,

    server_scid: ngtcp2.ConnectionID,
    initial_dcid: ngtcp2.ConnectionID,

    control_stream_id: i64 = -1,
    qpack_enc_stream_id: i64 = -1,
    qpack_dec_stream_id: i64 = -1,
    h3_setup_done: bool = false,
    closed: bool = false,
    close_error: ?ngtcp2.c.ngtcp2_ccerr = null,
    deadline_link: @import("../../../runtime/intrusive_deadline_queue.zig").Node(@This()) = .{},

    streams: quic_streams.Index(StreamState),

    pub fn handleExpiry(self: *Connection, ts: ngtcp2.c.ngtcp2_tstamp) !void {
        try quic_runtime.handleConnectionExpiry(self, SCOPE, "DoH3", ts);
    }

    pub fn markClosed(self: *Connection) void {
        if (self.closed) return;
        self.closed = true;
        if (self.retirement_queue) |queue| queue.append(self);
        self.pending_packet = .{};
        var it = self.streams.iterator();
        while (it.next()) |state| {
            if (state.processing) state.cancelQuery();
        }
    }

    pub fn deinit(self: *Connection) void {
        std.debug.assert(!self.dirty_queued);
        const routes = self.routes;
        const route = self.route;
        defer routes.release(route) catch platform.compat.process.terminateFailure();
        routes.retire(route) catch platform.compat.process.terminateFailure();
        // 先销毁协议连接，避免它们继续持有 stream state 指针。
        ngtcp2.conn_del(self.conn);
        nghttp3.conn_del(self.h3);

        self.streams.deinit();

        boringssl.SSL_free(self.ssl);
        self.allocator.destroy(self);
    }

    pub fn ensureStreamState(self: *Connection, stream_id: i64) !*StreamState {
        return self.streams.acquire(self, stream_id);
    }

    pub fn removeStreamState(self: *Connection, stream_id: i64) void {
        const st = self.streams.get(stream_id) orelse return;
        st.close_pending = true;
        if (st.processing) return;
        if (self.streams.remove(stream_id)) |state| self.streams.storage.release(state);
    }

    pub fn tryStartPendingJob(self: *Connection) !void {
        try self.result_ctx.runtime.tryAdmitInflightQuery();
        _ = self.pending_jobs.fetchAdd(1, .monotonic);
    }

    pub fn finishPendingJob(self: *Connection) void {
        _ = self.pending_jobs.fetchSub(1, .monotonic);
        self.result_ctx.runtime.finishInflightQuery();
    }

    pub fn maybeSetupHttp3(self: *Connection) !void {
        if (self.h3_setup_done) return;
        if (!ngtcp2.conn_get_handshake_completed(self.conn)) return;

        // Open and bind control stream idempotently across partial-failure retries.
        if (self.control_stream_id < 0) {
            var stream_id: i64 = -1;
            var rv = ngtcp2.conn_open_uni_stream(self.conn, &stream_id, null);
            if (rv != 0) return error.OpenControlStreamFailed;
            rv = nghttp3.conn_bind_control_stream(self.h3, stream_id);
            if (rv != 0) return error.BindControlStreamFailed;
            self.control_stream_id = stream_id;
        }

        // Open QPACK encoder/decoder streams
        if (self.qpack_enc_stream_id < 0) {
            var stream_id: i64 = -1;
            const rv = ngtcp2.conn_open_uni_stream(self.conn, &stream_id, null);
            if (rv != 0) return error.OpenQpackEncStreamFailed;
            self.qpack_enc_stream_id = stream_id;
        }
        if (self.qpack_dec_stream_id < 0) {
            var stream_id: i64 = -1;
            const rv = ngtcp2.conn_open_uni_stream(self.conn, &stream_id, null);
            if (rv != 0) return error.OpenQpackDecStreamFailed;
            self.qpack_dec_stream_id = stream_id;
        }
        const bind_rv = nghttp3.conn_bind_qpack_streams(self.h3, self.qpack_enc_stream_id, self.qpack_dec_stream_id);
        if (bind_rv != 0) return error.BindQpackStreamsFailed;

        self.h3_setup_done = true;
    }

    pub fn requestFlush(self: *Connection) void {
        quic_connection_loop.requestFlush(self);
    }

    pub fn sendErrorResponse(self: *Connection, stream_id: i64, st: *StreamState, status: u16, msg: []const u8) void {
        if (st.responded) return;
        response_submit.setTextResponse(self.allocator, st, status, msg) catch {
            logger.warn(SCOPE, "错误响应准备失败: protocol=doh3 stream_id={d} status={d} action=close_stream", .{ stream_id, status });
            self.dropStream(stream_id, st);
            return;
        };

        const rv = response_submit.submitTextResponse(self.h3, stream_id, st, status);
        if (rv != 0) {
            // 一旦 submit_response 失败，说明 H3 流状态已经不允许再发响应。
            // 这时如果再尝试回 500，会再次提交 :status，客户端就会看到
            // "pseudo header in trailer" / H3_FRAME_UNEXPECTED。正确做法是直接关流。
            logger.warn(SCOPE, "错误响应提交失败: protocol=doh3 stream_id={d} status={d} error={s}", .{ stream_id, status, std.mem.span(nghttp3.strerror(rv)) });
            response_submit.clearResponse(st);
            st.responded = true;
            self.abortResponseStream(stream_id, nghttp3.err_infer_quic_app_error_code(rv));
            return;
        }
        st.responded = true;
        self.requestFlush();
    }

    pub fn dropStream(self: *Connection, stream_id: i64, st: *StreamState) void {
        if (st.responded) return;
        st.responded = true;
        self.abortResponseStream(stream_id, nghttp3.c.NGHTTP3_H3_REQUEST_CANCELLED);
    }

    fn abortResponseStream(self: *Connection, stream_id: i64, app_error_code: u64) void {
        const h3_rv = nghttp3.conn_close_stream(self.h3, stream_id, app_error_code);
        const quic_rv = ngtcp2.conn_shutdown_stream_write(self.conn, 0, stream_id, app_error_code);
        quic_runtime.checkStreamOperationResult(h3_rv, .http3) catch {
            logger.warn(SCOPE, "关闭 HTTP/3 stream 失败: protocol=doh3 stream_id={d} error={s}", .{ stream_id, std.mem.span(nghttp3.strerror(h3_rv)) });
            self.markClosed();
        };
        quic_runtime.checkStreamOperationResult(quic_rv, .quic) catch {
            logger.warn(SCOPE, "关闭 QUIC stream 失败: protocol=doh3 stream_id={d} error={s}", .{ stream_id, quic_runtime.ngtcp2StrError(quic_rv) });
            self.markClosed();
        };
        self.requestFlush();
    }

    pub fn handleRequestEndStream(self: *Connection, stream_id: i64) !void {
        try RequestFlow.handleRequestEndStream(self, stream_id);
    }
};

const Doh3StreamState = StreamState;
const Doh3Connection = Connection;
const Doh3Routes = Routes;
const Doh3StreamMap = quic_streams.Index(StreamState);
const Doh3HandlersType = H3Handlers;
const Doh3ResultCtxType = Doh3ResultCtx;
const Doh3ResultQueueType = Doh3ResultQueue;
const Doh3ListenerStatsType = ListenerStats;
const Doh3LoopCtxType = LoopCtx;
const Doh3MetricsRuntimeCtxType = MetricsRuntimeCtx;

const ConnectionFactory = h3_connection.Handler(struct {
    pub const scope = SCOPE;
    pub const max_idle_timeout = quic_limits.MAX_IDLE_TIMEOUT_NS;
    pub const Connection = Doh3Connection;
    pub const Routes = Doh3Routes;
    pub const StreamMap = Doh3StreamMap;
    pub const Handlers = Doh3HandlersType;
    pub const ResultCtx = Doh3ResultCtxType;
    pub const ListenerStats = Doh3ListenerStatsType;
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
        pub const protocol = "doh3";
        pub const display_protocol = "DoH3";
        pub const Connection = Doh3Connection;
        pub const LoopCtx = Doh3LoopCtxType;
        pub const Routes = Doh3Routes;
        pub const ResultQueue = Doh3ResultQueueType;
        pub const MailboxEvent = Doh3MailboxEvent;
        pub const StreamState = Doh3StreamState;
        pub const ResultCtx = Doh3ResultCtxType;
        pub const ListenerStats = Doh3ListenerStatsType;
        pub const MetricsRuntimeCtx = Doh3MetricsRuntimeCtxType;
        pub const makeServerSslCtx = tls_mod.makeServerSslCtx;
        pub const processInboundPacket = PacketIngress.processInboundPacket;
        pub const deinitConnection = quic_connection_loop.deinitConnection;

        pub fn processResults(drained: []MailboxEvent) void {
            result_processor.processResults(Doh3Connection, AsyncSubmitCtx.resultFrom, drained);
        }

        pub fn flushConnection(conn: *Doh3Connection) void {
            quic_connection_loop.flushConnection(scope, protocol, connection_flush.flush, conn);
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
