// ingress/doh/h1/connection.zig - DoH HTTP/1.1 connection state and response flow.

const std = @import("std");
const query_mod = @import("../../../query/mod.zig");
const metrics_registry = @import("../../../observability/metrics_registry.zig");
const async_query_types = @import("../../../runtime/async_query_types.zig");
const request_execute = @import("../request/execute.zig");
const response_types = @import("../response/types.zig");
const upstream_operation = @import("../../../upstream/async_operation.zig");
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const platform = @import("../../../platform/mod.zig");
const response_body_mod = @import("../../../runtime/response_body.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const owner_mailbox = @import("../../../runtime/owner_mailbox.zig");
const stream_connection = @import("../../../runtime/listener/stream_connection.zig");
const stream_runtime = @import("../../../runtime/listener/stream_runtime.zig");
const stream_vtable_runtime = @import("../../../runtime/listener/stream_vtable_runtime.zig");
const stream_handoff = @import("../stream/handoff.zig");
const response_headers = @import("../response/headers.zig");
const dns_resolve = platform.compat.dns_resolve;
const pending_queue = @import("pending_queue.zig");
const close_mod = @import("close.zig");
const connection_flow = @import("connection_flow.zig");
const connection_resources = @import("connection_resources.zig");
const pending_request = @import("pending_request.zig");
const poller_logging = @import("poller_logging.zig");
const poller_work = @import("poller_work.zig");
const poller_state = @import("poller_state.zig");
const reader = @import("reader.zig");
const adapter = @import("adapter.zig");
const request_flow = @import("request_flow.zig");
const response_mod = @import("response.zig");
const response_flow = @import("response_flow.zig");
const state_mod = @import("state.zig");
const stats_mod = @import("stats.zig");
const vtable_mod = @import("vtable.zig");
const response_writer = @import("response_writer.zig");

const SCOPE = "listener.doh.http1";
const ResponseBody = response_body_mod.ResponseBody;
// HTTP/1.1 responses stay ordered by the pending queue, but shared client
// connections still get a small upstream window without leaving a long tail
// of canceled worker tasks when a benchmark closes the single shared socket.
const HTTP1_MAX_PIPELINED_REQUESTS: usize = 16;
// Keep per-event read/write bursts bounded so one busy connection does not starve
// peer connections on the same poller under high concurrency (e.g. N=200).
const HTTP1_MAX_READ_STEPS_PER_EVENT: usize = 8;
const HTTP1_MAX_WRITE_STEPS_PER_EVENT: usize = 8;

const ConnectionJob = stream_handoff.ConnectionJob;

const ConnPhase = enum {
    reading,
    writing,
};

const WaitIo = state_mod.WaitIo;

const CloseReason = stats_mod.CloseReason;

const HeadQueue = pending_queue.HeadQueue;

const QueryResult = runtime_common.query_result.QueryResult;

const readDeadlineTimeoutMsForState = state_mod.readDeadlineTimeoutMsForState;
const readingPollInterestForState = state_mod.readingPollInterestForState;

fn canAcceptMoreRequestsForState(close_after_response: bool, pending_count: usize, active_count: usize) bool {
    return !close_after_response and
        pending_count < HTTP1_MAX_PIPELINED_REQUESTS and
        active_count < HTTP1_MAX_PIPELINED_REQUESTS;
}

const PollerStats = stats_mod.PollerStats;

const ConnectionResources = connection_resources.Handler(struct {
    pub const ConnState = ConnectionState;
    pub const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
    pub const ResponseBody = response_body_mod.ResponseBody;
    pub const formatConnectionHeaderValue = state_mod.formatConnectionHeaderValue;
    pub const popHeadPendingRequest = pending_request.popHeadPendingRequest;
});

const ConnectionState = struct {
    allocator: std.mem.Allocator,
    runtime: *stream_runtime.Runtime,
    owner_poller: ?*Poller = null,
    tls_session: TLSSession,
    socket_owned: bool = true,
    admission: ?*@import("../../../runtime/capacity.zig").Capacity = null,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    peer_addr: dns_resolve.Address,
    conn_buf: std.ArrayList(u8),
    conn_buf_head: usize = 0,
    header_scan_offset: usize = 0,
    response_bytes: std.ArrayList(u8) = .empty,
    response_offset: usize = 0,
    response_body_len: usize = 0,
    request_keep_alive: bool = false,
    close_after_response: bool = false,
    current_request_id: [8]u8 = @splat(0),
    requests_started: usize = 0,
    pending_requests: HeadQueue(*PendingRequest) = .{},
    phase: ConnPhase = .reading,
    all_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    slot_index: ?usize = null,
    wait_io: WaitIo = .read,
    deferred_io: ?WaitIo = null,
    deferred_state: enum { none, queued, batch } = .none,
    deferred_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    deadline_ns: ?u64 = null,
    close_reason: ?CloseReason = null,
    closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    transport_closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    reaped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    query_refs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn init(
        allocator: std.mem.Allocator,
        runtime: *stream_runtime.Runtime,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        job: ConnectionJob,
    ) !ConnectionState {
        return ConnectionResources.init(allocator, runtime, dispatcher, listener_name, job);
    }

    pub fn closeTransport(self: *ConnectionState, graceful_shutdown: bool) void {
        ConnectionResources.closeTransport(self, graceful_shutdown);
    }

    pub fn markClosed(self: *ConnectionState, graceful_shutdown: bool) void {
        if (self.owner_poller) |loop| poller_work.cancelDeferred(loop, self);
        ConnectionResources.markClosed(self, graceful_shutdown);
    }

    pub fn deinitResources(self: *ConnectionState) void {
        if (self.owner_poller) |loop| poller_work.cancelDeferred(loop, self);
        ConnectionResources.deinitResources(self);
    }

    pub fn cleanupResponseBody(self: *ConnectionState) void {
        ConnectionResources.cleanupResponseBody(self);
    }

    pub fn prepareResponseBody(
        self: *ConnectionState,
        status: u16,
        reason: []const u8,
        content_type: []const u8,
        keep_alive: bool,
        body: *ResponseBody,
    ) !void {
        try ConnectionResources.prepareResponseBody(self, status, reason, content_type, keep_alive, body);
    }
};

const UpstreamDelivery = struct {
    op: *request_execute.PendingOp,
    generation: u64,
    completion: upstream_operation.UpstreamCompletion,
};

const PendingRequest = pending_request.PendingRequest(ConnectionState, ResultQueue.Receiver);
const AsyncResultEvent = struct {
    conn: *ConnectionState,
    request: *PendingRequest,
    request_id: [8]u8,
    result: QueryResult,
    status: u16 = 200,
    content_type: []const u8 = response_headers.DNS_MESSAGE_CONTENT_TYPE,
    upstream: ?UpstreamDelivery = null,
};
const Http1InlineResultCtx = struct {
    conn: *ConnectionState,
    request: *PendingRequest,
    event: ?AsyncResultEvent = null,
};
const ResultQueue = owner_mailbox.Mailbox(noreturn, noreturn, AsyncResultEvent, void);
const MailboxEvent = ResultQueue.Message;
const ResponseFlowAsyncResultEvent = AsyncResultEvent;

const Http1AsyncSubmitCtx = struct {
    pub fn onUpstreamCompletion(
        ctx_ptr: *anyopaque,
        op: *request_execute.PendingOp,
        generation: u64,
        completion: upstream_operation.UpstreamCompletion,
    ) void {
        const request: *PendingRequest = @ptrCast(@alignCast(ctx_ptr));
        const conn = request.conn;
        appendAsyncResult(conn, .{
            .conn = conn,
            .request = request,
            .request_id = request.request_id,
            .result = .{},
            .upstream = .{
                .op = op,
                .generation = generation,
                .completion = completion,
            },
        });
    }

    pub fn onInlineResult(ctx_ptr: *anyopaque, result_in: async_query_types.AsyncQueryResult) void {
        const ctx: *Http1InlineResultCtx = @ptrCast(@alignCast(ctx_ptr));
        var result = result_in;
        defer result.deinit();

        ctx.event = eventFromResult(ctx.conn, ctx.request, &result);
    }

    pub fn eventFromResult(conn: *ConnectionState, request: *PendingRequest, result: *async_query_types.AsyncQueryResult) AsyncResultEvent {
        switch (result.kind) {
            .ok => return .{
                .conn = conn,
                .request = request,
                .request_id = result.request_id,
                .result = QueryResult{
                    .response_body = result.moveBody(),
                },
            },
            .drop => return .{
                .conn = conn,
                .request = request,
                .request_id = result.request_id,
                .result = QueryResult{ .drop = true },
            },
            .failed => {
                const canceled = if (result.err) |err| err == error.Canceled else false;
                if (canceled or request.cancel_requested.load(.acquire)) {
                    return .{
                        .conn = conn,
                        .request = request,
                        .request_id = result.request_id,
                        .result = QueryResult{ .drop = true },
                    };
                }
                if (result.input_query.len != 0) {
                    if (runtime_common.query_result.buildServfailResponse(conn.allocator, result.input_query)) |servfail| {
                        return .{
                            .conn = conn,
                            .request = request,
                            .request_id = result.request_id,
                            .result = servfail,
                        };
                    }
                }
                var response = response_types.upstreamFailure();
                return .{
                    .conn = conn,
                    .request = request,
                    .request_id = result.request_id,
                    .status = response.status,
                    .content_type = response.content_type,
                    .result = QueryResult{
                        .response_body = ResponseBody.moveFrom(&response.body),
                    },
                };
            },
        }
    }

    fn appendAsyncResult(conn: *ConnectionState, event: AsyncResultEvent) void {
        const poller = conn.owner_poller.?;
        poller.enqueueResult(event);
    }
};

const Request = adapter.Request;
const connBufferedLen = reader.connBufferedLen;
const connHasPendingInput = reader.connHasPendingInput;

pub const Poller = poller_state.Poller(struct {
    pub const StreamRuntime = stream_runtime.Runtime;
    pub const Dispatcher = query_mod.Dispatcher;
    pub const ConnState = ConnectionState;
    pub const ResQueue = ResultQueue;
    pub const MboxEvent = MailboxEvent;
    pub const AsyncEvent = AsyncResultEvent;
    pub const InlineResultCtx = Http1InlineResultCtx;
    pub const Stats = PollerStats;
});

pub const ResultStorage = Poller.ResultStorage;

const RequestFlow = request_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const Request = adapter.Request;
    pub const CloseReason = stats_mod.CloseReason;
    pub const AsyncSubmitCtx = Http1AsyncSubmitCtx;
    pub const InlineResultCtx = Http1InlineResultCtx;
    pub const onInlineResult = Http1AsyncSubmitCtx.onInlineResult;
    pub const validateDohRequest = adapter.validateDohRequest;
    pub const requestErrorResponse = response_mod.requestErrorResponse;
    pub const consumeRequest = reader.consumeRequest;
    pub const appendPendingRequest = pending_request.appendPendingRequest;
    pub const popTailPendingRequest = pending_request.popTailPendingRequest;
    pub const connHasPendingRequests = http1ConnHasPendingRequests;
    pub const updateReadDeadline = http1UpdateReadDeadline;
    pub const updatePollRegistration = http1UpdatePollRegistration;
    pub const closeConnection = http1CloseConnection;
    pub const beginResponseBody = http1BeginResponseBody;
    pub const driveWritable = http1DriveWritable;
    pub const maybeStartQueuedHeadResponse = http1MaybeStartQueuedHeadResponse;
    pub const mapCloseReason = http1MapCloseReason;
    pub fn applyAsyncResult(loop: *Poller, conn: *ConnectionState, event: AsyncResultEvent) void {
        ResponseFlow.applyAsyncResult(loop, conn, event);
    }

    pub fn createPendingRequest(conn: *ConnectionState, request_id: [8]u8, keep_alive: bool) !*PendingRequest {
        return pending_request.createPendingRequest(PendingRequest, conn, request_id, keep_alive);
    }
});
const ResponseFlow = response_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const http_request_timeout_ms = state_mod.HTTP_REQUEST_TIMEOUT_MS;
    pub const AsyncResultEvent = ResponseFlowAsyncResultEvent;
    pub const finishPendingRequestQuery = pending_request.finishPendingRequestQuery;
    pub const destroyPendingRequest = pending_request.destroyPendingRequest;
    pub const cancelPendingRequests = pending_request.cancelPendingRequests;
    pub const headPendingRequest = pending_request.headPendingRequest;
    pub const pendingRequestCount = pending_request.pendingRequestCount;
    pub const connHasReadyHeadResponse = http1ConnHasReadyHeadResponse;
    pub const connHasInflightRequests = http1ConnHasInflightRequests;
    pub const connHasPendingInput = reader.connHasPendingInput;
    pub const connCanAcceptMoreRequests = http1ConnCanAcceptMoreRequests;
    pub const updatePollRegistration = http1UpdatePollRegistration;
    pub const closeConnection = http1CloseConnection;
    pub const driveWritable = http1DriveWritable;
    pub const deferReady = poller_work.deferReady;
    pub const mapStreamCloseReason = http1MapStreamCloseReason;
    pub const connBufferedLen = reader.connBufferedLen;
    pub const computeDeadlineNs = http1ComputeDeadlineNs;
    pub const eventFromResult = Http1AsyncSubmitCtx.eventFromResult;
});
const ConnectionFlow = connection_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const max_read_steps_per_event = HTTP1_MAX_READ_STEPS_PER_EVENT;
    pub const max_write_steps_per_event = HTTP1_MAX_WRITE_STEPS_PER_EVENT;
    pub const requestErrorResponse = response_mod.requestErrorResponse;
    pub const reasonPhrase = response_mod.reasonPhrase;
    pub const popHeadPendingRequest = pending_request.popHeadPendingRequest;
    pub const updateReadDeadline = http1UpdateReadDeadline;
    pub const updatePollRegistration = http1UpdatePollRegistration;
    pub const closeConnection = http1CloseConnection;
    pub const connCanAcceptMoreRequests = http1ConnCanAcceptMoreRequests;
    pub const maybeStartQueuedHeadResponse = http1MaybeStartQueuedHeadResponse;
    pub const tryReadRequestNonBlocking = reader.tryReadRequestNonBlocking;
    pub const connHasPendingRequests = http1ConnHasPendingRequests;
    pub const connHasInflightRequests = http1ConnHasInflightRequests;
    pub const respondSimpleError = http1RespondSimpleError;
    pub const connHasReadyHeadResponse = http1ConnHasReadyHeadResponse;
    pub const maybeStartHeadResponse = http1MaybeStartHeadResponse;
    pub const handleRequest = http1HandleRequest;
    pub const writeResponseNonBlocking = response_writer.writeResponseNonBlocking;
    pub const connHasPendingInput = reader.connHasPendingInput;
    pub const deferReady = poller_work.deferReady;
});

fn http1ComputeDeadlineNs(timeout_ms: u64) u64 {
    return runtime_common.deadline.afterMs(timeout_ms);
}

fn readDeadlineTimeoutMs(conn: *const ConnectionState) u64 {
    return readDeadlineTimeoutMsForState(connHasPendingInput(conn), http1ConnHasPendingRequests(conn) or http1ConnHasInflightRequests(conn));
}

fn http1UpdateReadDeadline(conn: *ConnectionState) void {
    conn.deadline_ns = http1ComputeDeadlineNs(readDeadlineTimeoutMs(conn));
}

fn http1ConnHasPendingRequests(conn: *const ConnectionState) bool {
    return pendingRequestCount(conn) != 0;
}

fn http1ConnHasInflightRequests(conn: *const ConnectionState) bool {
    return conn.query_refs.load(.acquire) != 0;
}

fn http1ConnCanAcceptMoreRequests(conn: *const ConnectionState) bool {
    return canAcceptMoreRequestsForState(
        conn.close_after_response,
        pendingRequestCount(conn),
        conn.query_refs.load(.acquire),
    );
}

fn http1ConnHasReadyHeadResponse(conn: *const ConnectionState) bool {
    const req = headPendingRequest(conn) orelse return false;
    return req.response_ready or req.response_drop;
}

fn readingPollInterest(conn: *const ConnectionState) stream_connection.PollInterest {
    return readingPollInterestForState(http1ConnCanAcceptMoreRequests(conn), connHasPendingInput(conn), conn.wait_io);
}

const popHeadPendingRequest = pending_request.popHeadPendingRequest;
const popTailPendingRequest = pending_request.popTailPendingRequest;
const appendPendingRequest = pending_request.appendPendingRequest;
const pendingRequestCount = pending_request.pendingRequestCount;
const headPendingRequest = pending_request.headPendingRequest;

fn http1MaybeStartQueuedHeadResponse(loop: *Poller, conn: *ConnectionState, failure_label: []const u8) void {
    if (conn.phase != .writing and http1ConnHasReadyHeadResponse(conn)) {
        if (http1MaybeStartHeadResponse(loop, conn)) {
            http1DriveWritable(loop, conn);
        }
        return;
    }

    if (conn.phase == .reading) {
        http1UpdateReadDeadline(conn);
        http1UpdatePollRegistration(loop, conn) catch http1CloseConnection(loop, conn, .internal_error, failure_label);
    }
}

const requestErrorResponse = response_mod.requestErrorResponse;

const HTTP1_STREAM_VTABLE = vtable_mod.make(
    ConnectionState,
    Poller,
    readingPollInterest,
    driveReadable,
    http1DriveWritable,
    closeConnWithStreamReason,
);

pub fn processWork(loop: *Poller) void {
    poller_work.processResults(
        loop,
        platform.compat.events.MAX_BATCH_EVENTS,
        applyAsyncResult,
        finalizeClosedConnection,
    );
    poller_work.processDeferred(
        loop,
        platform.compat.events.MAX_BATCH_EVENTS,
        driveDeferredConnection,
        finalizeClosedConnection,
    );
}

pub fn handleReady(loop: *Poller, slot: usize, flags: i16) void {
    const conn = loop.event_backend.connection(ConnectionState, slot) orelse return;
    stream_vtable_runtime.handleVTablePollEvent(ConnectionState, loop, SCOPE, "HTTP/1.1", HTTP1_STREAM_VTABLE, @ptrCast(loop), conn, flags, driveErrorReason);
}

pub fn handleExpired(loop: *Poller, slot: usize, now_ns: u64) void {
    const conn = loop.event_backend.connection(ConnectionState, slot) orelse return;
    const state = HTTP1_STREAM_VTABLE.current_state(@ptrCast(loop), @ptrCast(conn));
    if (state.closed) return;
    const deadline_ns = state.deadline_ns orelse return;
    if (deadline_ns > now_ns) {
        loop.event_backend.setDeadline(slot, deadline_ns) catch {
            http1CloseConnection(loop, conn, .internal_error, "更新超时定时器失败");
        };
        return;
    }
    http1CloseConnection(loop, conn, timeoutReason(conn), timeoutReasonLabel(conn));
}

pub fn closeAll(loop: *Poller) void {
    closeAllOpenConnections(loop);
}

pub fn finish(loop: *Poller) void {
    closeAllOpenConnections(loop);
    poller_work.processResults(
        loop,
        platform.compat.events.MAX_BATCH_EVENTS,
        applyAsyncResult,
        finalizeClosedConnection,
    );
    poller_logging.logPollerStats(loop);
}

pub fn hasPendingWork(loop: *const Poller) bool {
    return loop.results.hasPending() or loop.deferred.len != 0;
}

pub fn isDrained(loop: *Poller) bool {
    return loop.all_conns.len == 0 and loop.results.state().live == 0 and loop.deferred.len == 0;
}

fn driveReadable(loop: *Poller, conn: *ConnectionState) void {
    ConnectionFlow.driveReadable(loop, conn);
}

fn http1DriveWritable(loop: *Poller, conn: *ConnectionState) void {
    ConnectionFlow.driveWritable(loop, conn);
}

fn driveDeferredConnection(loop: *Poller, conn: *ConnectionState) void {
    const io = conn.deferred_io orelse return;
    conn.deferred_io = null;
    switch (io) {
        .read => driveReadable(loop, conn),
        .write => http1DriveWritable(loop, conn),
    }
}

fn http1HandleRequest(loop: *Poller, conn: *ConnectionState, req: Request) void {
    RequestFlow.handleRequest(loop, conn, req);
}

fn http1RespondSimpleError(loop: *Poller, conn: *ConnectionState, consumed_len: usize, keep_alive: bool, status: u16, reason: []const u8, body: []const u8, close_reason: CloseReason) void {
    RequestFlow.respondSimpleError(loop, conn, consumed_len, keep_alive, status, reason, body, close_reason);
}

fn applyAsyncResult(loop: *Poller, conn: *ConnectionState, event: AsyncResultEvent) void {
    ResponseFlow.applyAsyncResult(loop, conn, event);
}

fn http1BeginResponseBody(
    conn: *ConnectionState,
    status: u16,
    reason: []const u8,
    content_type: []const u8,
    keep_alive: bool,
    body: *ResponseBody,
) !void {
    try ResponseFlow.beginResponseBody(conn, status, reason, content_type, keep_alive, body);
}

fn http1MaybeStartHeadResponse(loop: *Poller, conn: *ConnectionState) bool {
    return ResponseFlow.maybeStartHeadResponse(loop, conn);
}

fn closeConnWithStreamReason(loop: *Poller, conn: *ConnectionState, reason: stream_connection.StreamCloseReason) void {
    ResponseFlow.closeConnWithStreamReason(loop, conn, reason);
}

fn http1MapCloseReason(reason: CloseReason) stream_connection.StreamCloseReason {
    return close_mod.mapCloseReason(reason);
}

fn http1MapStreamCloseReason(conn: *ConnectionState, reason: stream_connection.StreamCloseReason) CloseReason {
    return close_mod.mapStreamCloseReason(conn.phase, connHasPendingInput(conn), reason);
}

fn timeoutReason(conn: *ConnectionState) stream_connection.StreamCloseReason {
    return close_mod.timeoutReason(conn);
}

fn timeoutReasonLabel(conn: *ConnectionState) []const u8 {
    return close_mod.timeoutReasonLabel(
        conn.phase,
        connHasPendingInput(conn),
        http1ConnHasPendingRequests(conn),
        http1ConnHasInflightRequests(conn),
    );
}

fn driveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
    return close_mod.driveErrorReason(err);
}

fn http1CloseConnection(loop: *Poller, conn: *ConnectionState, reason: stream_connection.StreamCloseReason, label: []const u8) void {
    stream_vtable_runtime.closeVTableConnection(ConnectionState, loop, SCOPE, "HTTP/1.1", HTTP1_STREAM_VTABLE, @ptrCast(loop), conn, reason, label);
}

fn closeAllOpenConnections(loop: *Poller) void {
    stream_vtable_runtime.closeAllOpenVTableConnections(ConnectionState, loop, SCOPE, "HTTP/1.1", HTTP1_STREAM_VTABLE, @ptrCast(loop), .stopping, "listener stopping");
}

fn finalizeClosedConnection(loop: *Poller, conn: *ConnectionState) void {
    stream_vtable_runtime.finalizeVTableConnection(ConnectionState, loop, HTTP1_STREAM_VTABLE, @ptrCast(loop), conn);
}

fn http1UpdatePollRegistration(loop: *Poller, conn: *ConnectionState) !void {
    try stream_vtable_runtime.refreshVTablePollRegistration(ConnectionState, loop, HTTP1_STREAM_VTABLE, @ptrCast(loop), conn);
}

pub fn adoptRouted(loop: *Poller, slot: usize, tag_value: u8, job: ConnectionJob) void {
    const conn = loop.allocator.create(ConnectionState) catch {
        loop.event_backend.unregister(slot);
        stream_handoff.cleanupAdoptedJob(job);
        return;
    };
    conn.* = ConnectionState.init(
        loop.allocator,
        loop.runtime,
        loop.dispatcher,
        loop.listener_name,
        job,
    ) catch {
        loop.allocator.destroy(conn);
        loop.event_backend.unregister(slot);
        stream_handoff.cleanupAdoptedJob(job);
        return;
    };
    conn.admission = job.admission;
    conn.owner_poller = loop;
    conn.socket_owned = false;

    loop.connections_index.add(conn) catch {
        loop.event_backend.unregister(slot);
        conn.markClosed(false);
        stream_connection.destroy(conn);
        return;
    };
    loop.event_backend.rebind(slot, conn.tls_session.socket_fd, conn, tag_value) catch {
        _ = loop.connections_index.remove(conn);
        loop.event_backend.unregister(slot);
        conn.markClosed(false);
        stream_connection.destroy(conn);
        return;
    };
    conn.slot_index = slot;
    loop.all_conns.push(conn);
    loop.stats.accepted += 1;
    loop.stats.live_peak = @max(loop.stats.live_peak, loop.all_conns.len);
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteConnectionAccepted(conn.listener_name);
    }

    http1UpdatePollRegistration(loop, conn) catch {
        http1CloseConnection(loop, conn, .internal_error, "更新 HTTP/1.1 事件失败");
        return;
    };
    // Schedule an immediate drive after handshake handoff so data already queued in TLS or the socket is read.
    loop.event_backend.requestWork(slot) catch {
        http1CloseConnection(loop, conn, .internal_error, "调度 HTTP/1.1 待读事件失败");
    };
}
