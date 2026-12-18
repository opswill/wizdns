// ingress/doh/h2/connection.zig - DoH HTTP/2 connection and session lifecycle.

const std = @import("std");
const SCOPE = "listener.doh.http2";
const async_query_types = @import("../../../runtime/async_query_types.zig");
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const platform = @import("../../../platform/mod.zig");
const nghttp2 = @import("../../../platform/mod.zig").bindings.http2;
const response_body_mod = @import("../../../runtime/response_body.zig");
const stream_io = @import("../../../transport/io/stream.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const owner_mailbox = @import("../../../runtime/owner_mailbox.zig");
const stream_connection = @import("../../../runtime/listener/stream_connection.zig");
const stream_runtime = @import("../../../runtime/listener/stream_runtime.zig");
const stream_vtable_runtime = @import("../../../runtime/listener/stream_vtable_runtime.zig");
const logger = @import("../../../observability/logger.zig");
const metrics_registry = @import("../../../observability/metrics_registry.zig");
const metrics_lib = @import("../../../observability/metrics.zig");
const request_execute = @import("../request/execute.zig");
const upstream_operation = @import("../../../upstream/async_operation.zig");
const stream_handoff = @import("../stream/handoff.zig");
const response_headers = @import("../response/headers.zig");
const response_types = @import("../response/types.zig");
const adapter_mod = @import("adapter.zig");
const connection_io = @import("connection_io.zig");
const context_mod = @import("context.zig");
const closing_wait = @import("closing_wait.zig");
const policy_mod = @import("policy.zig");
const poller_state = @import("poller_state.zig");
const result_processor = @import("result_processor.zig");
const query_context = @import("query_context.zig");
const preface_mod = @import("preface.zig");
const request_flow = @import("request_flow.zig");
const response_submit = @import("response_submit.zig");
const send_mod = @import("send.zig");
const stream_state_mod = @import("stream_state.zig");
const vtable_mod = @import("vtable.zig");

const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;

const ResponseBody = response_body_mod.ResponseBody;

const PendingSendWait = policy_mod.PendingSendWait;

const ResultKind = enum {
    response,
    @"error",
    drop,
};

const StreamState = stream_state_mod.StreamState;

const UpstreamDelivery = struct {
    op: *request_execute.PendingOp,
    generation: u64,
    completion: upstream_operation.UpstreamCompletion,
};

const QueryResult = struct {
    conn: *ConnectionState,
    stream_state: *StreamState,
    stream_id: i32,
    request_id: [8]u8,
    kind: ResultKind,
    status: u16 = 200,
    content_type: []const u8 = response_headers.DNS_MESSAGE_CONTENT_TYPE,
    body: ResponseBody = .empty,
    upstream: ?UpstreamDelivery = null,
};

const ConnectionJob = stream_handoff.ConnectionJob;

const http2FlushSendNonBlocking = send_mod.flushSendNonBlocking;
const http2ResetStream = response_submit.resetStream;
const http2SubmitError = response_submit.submitError;
const resetStream = http2ResetStream;
const submitError = http2SubmitError;
const http2SubmitResponseForState = response_submit.submitResponseForState;

pub const StreamStorage = @import("stream_storage.zig").Storage;

pub const ResultQueue = owner_mailbox.Mailbox(noreturn, noreturn, QueryResult, void);

const QueryAsyncState = query_context.QueryAsyncState;
const QueryContext = query_context.QueryContext;
const ConnContext = context_mod.ConnContext;
const http2DestroyStream = context_mod.destroyStream;

const validateInitialHttp2Preface = preface_mod.validateInitialHttp2Preface;

const ResultDelivery = struct {
    pub fn appendResult(result: QueryResult) void {
        const poller = result.conn.owner_poller.?;
        var receiver = result.stream_state.receiver.?;
        result.stream_state.receiver = null;
        defer receiver.deinit();
        // Publication permits the owner to reclaim both the stream and connection.
        const published = receiver.complete(result, &poller.event_backend.loop) catch platform.compat.process.terminateFailure();
        switch (published) {
            .published => |wake_error| if (wake_error != null) platform.compat.process.terminateFailure(),
            .ignored => {
                if (result.upstream) |u| {
                    u.op.discardOnOwner(u.completion);
                } else {
                    var body = result.body;
                    body.deinit();
                }
            },
        }
    }
};

const AsyncSubmitCtx = struct {
    pub const InlineResultCtx = struct {
        conn: *ConnectionState,
        state: *StreamState,
        request_id: [8]u8,
        result: ?QueryResult = null,
    };

    pub fn onUpstreamCompletion(
        ctx_ptr: *anyopaque,
        op: *request_execute.PendingOp,
        generation: u64,
        completion: upstream_operation.UpstreamCompletion,
    ) void {
        const state: *StreamState = @ptrCast(@alignCast(ctx_ptr));
        const request_id = state.request_id orelse @as([8]u8, @splat(0));
        const stream_id = state.stream_id;
        const conn_ptr = state.owner_conn orelse {
            op.discardOnOwner(completion);
            return;
        };
        const conn: *ConnectionState = @ptrCast(@alignCast(conn_ptr));
        ResultDelivery.appendResult(.{
            .conn = conn,
            .stream_state = state,
            .stream_id = stream_id,
            .request_id = request_id,
            .kind = .drop,
            .upstream = .{
                .op = op,
                .generation = generation,
                .completion = completion,
            },
        });
    }

    pub fn onInlineResult(ctx_ptr: *anyopaque, result_in: async_query_types.AsyncQueryResult) void {
        const ctx: *InlineResultCtx = @ptrCast(@alignCast(ctx_ptr));
        var result = result_in;
        defer result.deinit();
        ctx.result = resultFrom(ctx.conn, ctx.state, ctx.request_id, ctx.state.stream_id, &result);
    }

    pub fn applyInlineResult(result: QueryResult) void {
        const conn = result.conn;
        const poller = conn.owner_poller orelse {
            var dropped = result;
            dropped.body.deinit();
            dropped.stream_state.inflight_query = false;
            conn.finishInflightQuery();
            return;
        };
        PollerResults.processInlineResult(poller, result);
    }

    pub fn resultFrom(conn: *ConnectionState, state: *StreamState, request_id: [8]u8, stream_id: i32, result: *async_query_types.AsyncQueryResult) QueryResult {
        switch (result.kind) {
            .ok => return .{
                .conn = conn,
                .stream_state = state,
                .stream_id = stream_id,
                .request_id = request_id,
                .kind = .response,
                .status = 200,
                .content_type = response_headers.DNS_MESSAGE_CONTENT_TYPE,
                .body = result.moveBody(),
            },
            .drop => return .{
                .conn = conn,
                .stream_state = state,
                .stream_id = stream_id,
                .request_id = request_id,
                .kind = .drop,
            },
            .failed => {
                if (result.err) |err| {
                    if (err == error.Canceled) {
                        return .{
                            .conn = conn,
                            .stream_state = state,
                            .stream_id = stream_id,
                            .request_id = request_id,
                            .kind = .drop,
                        };
                    }
                }
                if (runtime_common.query_result.buildServfailBody(conn.allocator, result.input_query)) |body| {
                    return .{
                        .conn = conn,
                        .stream_state = state,
                        .stream_id = stream_id,
                        .request_id = request_id,
                        .kind = .response,
                        .status = 200,
                        .content_type = response_headers.DNS_MESSAGE_CONTENT_TYPE,
                        .body = body,
                    };
                }
                var response = response_types.upstreamFailure();
                return .{
                    .conn = conn,
                    .stream_state = state,
                    .stream_id = stream_id,
                    .request_id = request_id,
                    .kind = .@"error",
                    .status = response.status,
                    .content_type = response.content_type,
                    .body = ResponseBody.moveFrom(&response.body),
                };
            },
        }
    }
};
const ConnectionIo = connection_io.Handler(struct {
    pub const flushSendNonBlocking = http2FlushSendNonBlocking;

    pub fn closeConnection(loop: *Poller, conn: *ConnectionState, reason: stream_connection.StreamCloseReason, label: []const u8) void {
        stream_vtable_runtime.closeVTableConnection(ConnectionState, loop, SCOPE, "HTTP/2", HTTP2_STREAM_VTABLE, @ptrCast(loop), conn, reason, label);
    }

    pub fn requestWork(loop: *Poller, conn: *ConnectionState) !void {
        if (conn.slot_index) |slot| try loop.event_backend.requestWork(slot);
    }
});
const PollerResults = result_processor.Handler(struct {
    pub const scope = SCOPE;
    pub const destroyStream = http2DestroyStream;
    pub const resetStream = http2ResetStream;
    pub const submitError = http2SubmitError;
    pub const submitResponseForState = http2SubmitResponseForState;
    pub const flushSendNonBlocking = http2FlushSendNonBlocking;
    pub const driveErrorReason = http2DriveErrorReason;
    pub const processClosingConn = ClosingWait.processConn;
    pub const maybeCloseConnection = http2MaybeCloseConnection;
    pub const closeConnection = http2CloseConnection;
    pub const updatePollRegistration = http2UpdatePollRegistration;
    pub const resultFrom = AsyncSubmitCtx.resultFrom;
});

const ConnectionState = struct {
    allocator: std.mem.Allocator,
    owner_poller: ?*Poller = null,
    slot_index: ?usize = null,
    all_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    tls_session: TLSSession,
    peer_addr: dns_resolve.Address,
    query_async: QueryAsyncState,
    query_ctx: QueryContext,
    conn_ctx: ConnContext,
    session: ?*nghttp2.nghttp2_session = null,
    pending_send: std.ArrayList(u8),
    pending_send_off: usize = 0,
    pending_send_wait: PendingSendWait = .none,
    read_wait_io: PendingSendWait = .none,
    peer_closed: bool = false,
    socket_owned: bool = true,
    admission: ?*@import("../../../runtime/capacity.zig").Capacity = null,
    graceful_shutdown: bool = false,
    request_count: usize = 0,
    idle_deadline_ns: u64,
    closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    reaped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    result_touch_queued: bool = false,
    touch_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    closing_listed: bool = false,
    closing_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},

    pub fn init(allocator: std.mem.Allocator, callbacks: ?*nghttp2.nghttp2_session_callbacks, max_concurrent_streams: u32, streams: *StreamStorage, job: ConnectionJob) !*ConnectionState {
        const self = try allocator.create(ConnectionState);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .tls_session = job.tls_session,
            .peer_addr = job.peer_addr,
            .query_async = undefined,
            .query_ctx = undefined,
            .conn_ctx = undefined,
            .pending_send = .empty,
            .idle_deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS),
        };

        errdefer self.pending_send.deinit(allocator);
        self.query_async = QueryAsyncState.init(allocator);

        self.query_ctx = QueryContext.init(job.dispatcher, job.listener_name, job.peer_addr, &self.query_async);
        self.conn_ctx = ConnContext.init(streams, self, &self.tls_session, job.peer_addr, &self.query_ctx);
        errdefer self.conn_ctx.deinit();

        var options: ?*nghttp2.nghttp2_option = null;
        if (nghttp2.nghttp2_option_new(&options) != 0) return error.Http2OptionInitFailed;
        defer nghttp2.nghttp2_option_del(options);
        nghttp2.nghttp2_option_set_max_deflate_dynamic_table_size(options, 0);

        if (nghttp2.nghttp2_session_server_new2(&self.session, callbacks, &self.conn_ctx, options) != 0) return error.Http2SessionInitFailed;
        errdefer nghttp2.nghttp2_session_del(self.session);

        try validateInitialHttp2Preface(job.conn_buf.items);
        const settings = [_]nghttp2.nghttp2_settings_entry{
            .{
                .settings_id = nghttp2.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS,
                .value = max_concurrent_streams,
            },
        };
        // 这里按 listener runtime 预算宣告高水位，不用固定小值限制压测吞吐。
        // H2 单连接仍只能由所属 poller 推进，真正的多核扩展依赖客户端建立更多连接。
        if (nghttp2.nghttp2_submit_settings(self.session, nghttp2.NGHTTP2_FLAG_NONE, &settings, settings.len) != 0) {
            return error.Http2SubmitSettingsFailed;
        }
        try http2FlushSendNonBlocking(&self.tls_session, allocator, &self.pending_send, &self.pending_send_off, &self.pending_send_wait, self.session);

        return self;
    }

    pub fn deinitResources(self: *ConnectionState) void {
        std.debug.assert(!self.result_touch_queued and self.touch_link.prev == null and self.touch_link.next == null);
        self.pending_send.deinit(self.allocator);
        if (self.session) |session| nghttp2.nghttp2_session_del(session);
        self.conn_ctx.deinit();
        self.closeTransport();
        if (self.socket_owned) {
            compat_socket.close(self.tls_session.socket_fd);
            self.socket_owned = false;
        }
    }

    fn closeTransport(self: *ConnectionState) void {
        if (self.graceful_shutdown and !self.peer_closed) {
            self.tls_session.shutdownGracefully() catch {};
        }
        self.tls_session.deinit();
    }

    pub fn hasPendingSend(self: *ConnectionState) bool {
        return self.pending_send_off < self.pending_send.items.len;
    }

    pub fn hasPendingWork(self: *ConnectionState) bool {
        return self.query_async.async_refs.load(.acquire) != 0 or
            self.result_touch_queued;
    }

    pub fn wantRead(self: *ConnectionState) bool {
        if (self.peer_closed) return false;
        return (nghttp2.nghttp2_session_want_read(self.session) != 0) or self.pending_send_wait == .read or self.read_wait_io == .read;
    }

    pub fn wantWrite(self: *ConnectionState) bool {
        return self.hasPendingSend() or (nghttp2.nghttp2_session_want_write(self.session) != 0) or self.pending_send_wait == .write or self.read_wait_io == .write;
    }

    pub fn refreshIdleDeadline(self: *ConnectionState) void {
        self.idle_deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
    }

    pub fn finishInflightQuery(self: *ConnectionState) void {
        self.query_async.releaseInflightRef();
        if (self.owner_poller) |poller| {
            poller.runtime.finishInflightQuery();
        }
    }
};

const PollerStats = struct {
    base: runtime_common.stream_stats.StreamPollerStats = .{},
};

pub const Poller = poller_state.Poller(struct {
    pub const StreamRuntime = stream_runtime.Runtime;
    pub const StreamStorage = @import("stream_storage.zig").Storage;
    pub const ConnState = ConnectionState;
    pub const ResQueue = ResultQueue;
    pub const MboxEvent = ResultQueue.Message;
    pub const Stats = PollerStats;

    pub fn installCallbacks(callbacks: ?*nghttp2.nghttp2_session_callbacks) void {
        adapter_mod.install(callbacks, SCOPE, processRequest, submitError, resetStream);
    }
});
const Http2Poller = Poller;
pub const ResultStorage = Poller.ResultStorage;

const Http2ConnectionState = ConnectionState;
const ClosingWait = closing_wait.Handler(struct {
    pub const Poller = Http2Poller;
    pub const Conn = Http2ConnectionState;

    pub fn finalizeConnection(loop: *Http2Poller, conn: *Http2ConnectionState) void {
        stream_vtable_runtime.finalizeVTableConnection(Http2ConnectionState, loop, HTTP2_STREAM_VTABLE, @ptrCast(loop), conn);
    }
});

fn http2MaybeCloseConnection(loop: *Poller, conn: *ConnectionState) bool {
    return ConnectionIo.maybeCloseConnection(loop, conn);
}

fn driveBufferedPlaintext(loop: *Poller, conn: *ConnectionState, initial_data: []const u8) !void {
    try ConnectionIo.driveBufferedPlaintext(loop, conn, initial_data);
}

fn driveReadable(loop: *Poller, conn: *ConnectionState) !void {
    try ConnectionIo.driveReadable(loop, conn);
}

fn driveWritable(loop: *Poller, conn: *ConnectionState) !void {
    try ConnectionIo.driveWritable(loop, conn);
}

pub fn adoptRouted(loop: *Poller, slot: usize, tag_value: u8, job: ConnectionJob) void {
    const conn = ConnectionState.init(loop.allocator, loop.callbacks, loop.max_concurrent_streams, loop.streams, job) catch |err| {
        loop.event_backend.unregister(slot);
        stream_handoff.cleanupAdoptedJob(job);
        logger.err(SCOPE, "初始化共享连接失败: protocol=http2 error={s}", .{@errorName(err)});
        return;
    };
    var initial_buffer = job.conn_buf;
    defer initial_buffer.deinit(job.allocator);
    conn.admission = job.admission;
    conn.owner_poller = loop;
    conn.socket_owned = false;

    loop.connections_index.add(conn) catch {
        loop.event_backend.unregister(slot);
        stream_connection.destroy(conn);
        return;
    };
    loop.event_backend.rebind(slot, conn.tls_session.socket_fd, conn, tag_value) catch {
        _ = loop.connections_index.remove(conn);
        loop.event_backend.unregister(slot);
        stream_connection.destroy(conn);
        return;
    };
    conn.slot_index = slot;
    loop.all_conns.push(conn);
    loop.stats.base.noteAccepted(loop.all_conns.len);
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteConnectionAccepted(conn.conn_ctx.query_ctx.listener_name);
    }
    driveBufferedPlaintext(loop, conn, initial_buffer.items) catch |err| {
        stream_vtable_runtime.closeVTableConnection(ConnectionState, loop, SCOPE, "HTTP/2", HTTP2_STREAM_VTABLE, @ptrCast(loop), conn, http2DriveErrorReason(err), @errorName(err));
        return;
    };
    if (!loop.connections_index.contains(conn)) return;
    stream_vtable_runtime.refreshVTablePollRegistration(ConnectionState, loop, HTTP2_STREAM_VTABLE, @ptrCast(loop), conn) catch {
        stream_vtable_runtime.closeVTableConnection(ConnectionState, loop, SCOPE, "HTTP/2", HTTP2_STREAM_VTABLE, @ptrCast(loop), conn, .internal_error, "更新 HTTP/2 事件失败");
        return;
    };
    // Schedule an immediate drive after handshake handoff so data already queued in TLS or the socket is read.
    loop.event_backend.requestWork(slot) catch {
        stream_vtable_runtime.closeVTableConnection(ConnectionState, loop, SCOPE, "HTTP/2", HTTP2_STREAM_VTABLE, @ptrCast(loop), conn, .internal_error, "调度 HTTP/2 待读事件失败");
    };
}

pub fn processWork(loop: *Poller) void {
    PollerResults.processResults(loop);
    ClosingWait.processPoller(loop);
}

pub fn handleReady(loop: *Poller, slot: usize, flags: i16) void {
    const conn = loop.event_backend.connection(ConnectionState, slot) orelse return;
    stream_vtable_runtime.handleVTablePollEvent(ConnectionState, loop, SCOPE, "HTTP/2", HTTP2_STREAM_VTABLE, @ptrCast(loop), conn, flags, http2DriveErrorReason);
}

pub fn handleExpired(loop: *Poller, slot: usize, now_ns: u64) void {
    const conn = loop.event_backend.connection(ConnectionState, slot) orelse return;
    const state = HTTP2_STREAM_VTABLE.current_state(@ptrCast(loop), @ptrCast(conn));
    if (state.closed) return;
    const deadline_ns = state.deadline_ns orelse return;
    if (deadline_ns > now_ns) {
        loop.event_backend.setDeadline(slot, deadline_ns) catch {
            http2CloseConnection(loop, conn, .internal_error, "更新超时定时器失败");
        };
        return;
    }
    http2CloseConnection(loop, conn, timeoutReason(conn), timeoutLabel(conn));
}

pub fn closeAll(loop: *Poller) void {
    stream_vtable_runtime.closeAllOpenVTableConnections(ConnectionState, loop, SCOPE, "HTTP/2", HTTP2_STREAM_VTABLE, @ptrCast(loop), .stopping, "listener stopping");
}

pub fn finish(loop: *Poller) void {
    closeAll(loop);
    runtime_common.stream_stats.logStreamPollerStats(SCOPE, "HTTP/2", loop.poller_id, &loop.stats.base);
}

pub fn hasPendingWork(loop: *const Poller) bool {
    return loop.results.hasPending();
}

pub fn isDrained(loop: *Poller) bool {
    return loop.all_conns.len == 0 and loop.results.state().live == 0;
}

fn http2CloseConnection(loop: *Poller, conn: *ConnectionState, reason: stream_connection.StreamCloseReason, label: []const u8) void {
    stream_vtable_runtime.closeVTableConnection(ConnectionState, loop, SCOPE, "HTTP/2", HTTP2_STREAM_VTABLE, @ptrCast(loop), conn, reason, label);
}

fn http2UpdatePollRegistration(loop: *Poller, conn: *ConnectionState) !void {
    try stream_vtable_runtime.refreshVTablePollRegistration(ConnectionState, loop, HTTP2_STREAM_VTABLE, @ptrCast(loop), conn);
}

fn timeoutReason(_: *ConnectionState) stream_connection.StreamCloseReason {
    return .timeout;
}

fn timeoutLabel(_: *ConnectionState) []const u8 {
    return "空闲超时";
}

fn http2DriveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
    return switch (err) {
        error.EndOfStream => .peer_eof,
        error.Http2RecvFailed, error.Http2ProtocolMismatch => .protocol_error,
        error.BrokenPipe => .write_error,
        else => .internal_error,
    };
}

const Http2DriveReadableFn = driveReadable;
const Http2DriveWritableFn = driveWritable;

const HTTP2_STREAM_VTABLE = vtable_mod.make(struct {
    pub const Conn = ConnectionState;
    pub const Poller = Http2Poller;

    pub fn deinitConnection(conn: *ConnectionState) void {
        stream_connection.destroy(conn);
    }

    pub fn currentState(conn: *ConnectionState) stream_connection.StreamConnectionState {
        return .{
            .socket_fd = conn.tls_session.socket_fd,
            .peer_addr = conn.peer_addr,
            .interest = if (conn.closed.load(.acquire)) .none() else blk: {
                if (conn.wantRead() and conn.wantWrite()) break :blk .readWrite();
                if (conn.wantWrite()) break :blk .writable();
                if (conn.wantRead()) break :blk .readable();
                break :blk .none();
            },
            .deadline_ns = if (conn.closed.load(.acquire) or conn.hasPendingWork()) null else conn.idle_deadline_ns,
            .closed = conn.closed.load(.acquire),
        };
    }

    pub const driveReadable = Http2DriveReadableFn;
    pub const driveWritable = Http2DriveWritableFn;

    pub fn startClose(loop: *Http2Poller, conn: *ConnectionState, reason: stream_connection.StreamCloseReason) void {
        if (!conn.closed.swap(true, .acq_rel)) {
            loop.stats.base.noteClose(reason, conn.request_count);
            if (metrics_registry.metricsCollector()) |collector| {
                collector.noteConnectionClosed(conn.conn_ctx.query_ctx.listener_name, metrics_lib.ListenerCloseReason.fromStreamReason(reason));
            }
            var next = conn.conn_ctx.active_streams.head;
            while (next) |state| {
                next = state.active_link.next;
                if (state.inflight_query) state.cancelQuery();
            }
        }
        conn.graceful_shutdown = reason == .completed;
        conn.closeTransport();
        ClosingWait.schedule(loop, conn);
    }

    pub fn isFullyDrained(conn: *ConnectionState) bool {
        return conn.closed.load(.acquire) and !conn.hasPendingWork();
    }
});

fn processRequest(ctx: *ConnContext, session: ?*nghttp2.nghttp2_session, state: *StreamState, scope: []const u8) ![8]u8 {
    return request_flow.processRequest(ConnectionState, AsyncSubmitCtx, submitError, ctx, session, state, scope);
}
