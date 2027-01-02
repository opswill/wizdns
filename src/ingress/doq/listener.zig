// DNS-over-QUIC listener and per-connection query orchestration.

const std = @import("std");
const logger = @import("../../observability/logger.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const quic_streams = @import("../../runtime/listener/quic_streams.zig");
const intrusive_list = @import("../../runtime/intrusive_list.zig");
const Retirement = @import("../../runtime/listener/datagram_retirement.zig");
const query_mod = @import("../../query/mod.zig");
const config = @import("../../config/mod.zig");
const owners = @import("../quic/connection_owner.zig");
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
const alpn = @import("../../wire/mod.zig").alpn;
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

const DoqMailboxEvent = doq_result.Mailbox.Message;
const DoqResultQueue = doq_result.Mailbox;
const DoqResultCtx = owners.ResultContext(StreamState);
const DoqMetricsRuntimeCtx = quic_metrics_runtime.RuntimeCtx(DoqResultQueue, doq_stream.StreamState);
const DoqHandlers = doq_callback_handlers.Handlers(Connection);

const DoqLoopCtx = owners.LoopContext(Connection, StreamState);

const RequestFlow = doq_request_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const Connection = DoqConnection;
    pub const StreamState = DoqStreamState;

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
const PacketIngress = quic_connection_loop.PacketIngress(Connection, DoqLoopCtx, Connections, SCOPE, "doq", ConnectionFactory.create);

const StreamMap = quic_streams.Index(StreamState);

const Connection = struct {
    allocator: std.mem.Allocator,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,

    result_ctx: *DoqResultCtx,
    stats: *owners.ListenerStats,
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

    server_scid: ngtcp2.ConnectionID,

    streams: StreamMap,
    pending_output: intrusive_list.List(StreamState, "output_link") = .{},

    closed: bool = false,
    close_reason: metrics_lib.ListenerCloseReason = .other,
    close_error: ?ngtcp2.c.ngtcp2_ccerr = null,
    deadline_link: @import("../../runtime/intrusive_deadline_queue.zig").Node(@This()) = .{},

    pub fn handleExpiry(self: *Connection, ts: ngtcp2.c.ngtcp2_tstamp) !void {
        // Loss recovery must advance even when no packets arrive.
        const was_closed = self.closed;
        try quic_runtime.handleConnectionExpiry(self, SCOPE, "DoQ", ts);
        if (!was_closed and self.closed) self.close_reason = .timeout;
    }

    pub fn markClosed(self: *Connection) void {
        self.markClosedWithReason(.other);
    }

    pub fn markClosedWithReason(self: *Connection, reason: metrics_lib.ListenerCloseReason) void {
        if (self.closed) return;
        self.close_reason = reason;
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
        // Destroy the connection before releasing the streams it references.
        ngtcp2.conn_del(self.conn);

        self.streams.deinit();

        boringssl.SSL_free(self.ssl);
        self.allocator.destroy(self);
    }

    pub fn queueResponseBody(self: *Connection, st: *StreamState, body: *ResponseBody) !void {
        try doq_connection_output.queueResponseBody(self, st, body);
    }

    pub fn rejectStreamCapacity(self: *Connection, stream_id: i64) void {
        const quic_rv = ngtcp2.c.ngtcp2_conn_shutdown_stream(self.conn, 0, stream_id, doq_wire.EXCESSIVE_LOAD);
        quic_runtime.checkStreamOperationResult(quic_rv, .quic) catch {
            logger.warn(SCOPE, "拒绝超限 QUIC stream 失败: protocol=doq stream_id={d} error={s}", .{ stream_id, quic_runtime.ngtcp2StrError(quic_rv) });
            self.markClosedWithReason(.protocol_error);
        };
        self.requestFlush();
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

const ConnectionFactory = doq_connection_factory.Handler(struct {
    pub const scope = SCOPE;
    pub const max_idle_timeout = quic_limits.MAX_IDLE_TIMEOUT_NS;
    pub const Connection = DoqConnection;
    pub const Routes = DoqRoutes;
    pub const StreamMap = DoqStreamMap;
    pub const Handlers = DoqHandlers;
    pub const LoopCtx = DoqLoopCtx;
});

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
        pub const LoopCtx = DoqLoopCtx;
        pub const Routes = DoqRoutes;
        pub const ResultQueue = DoqResultQueue;
        pub const MailboxEvent = DoqMailboxEvent;
        pub const StreamState = DoqStreamState;
        pub const ResultCtx = DoqResultCtx;
        pub const ListenerStats = owners.ListenerStats;
        pub const MetricsRuntimeCtx = DoqMetricsRuntimeCtx;
        pub const matchesAlpn = alpn.isDoq;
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
