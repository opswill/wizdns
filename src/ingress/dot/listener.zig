// DNS over TLS (DoT) listener implementation - RFC 7858

const std = @import("std");
const query_mod = @import("../../query/mod.zig");
const query_operation = @import("../../query/operation.zig");
const upstream_operation = @import("../../upstream/async_operation.zig");
const TLSSession = @import("../../transport/tls/context.zig").TLSSession;
const metrics_registry = @import("../../observability/metrics_registry.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const logger = @import("../../observability/logger.zig");
const config = @import("../../config/mod.zig");
const shared_queue = @import("../../runtime/shared_queue.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const dns_stream_query_flow = @import("../dns_stream/query_flow.zig");
const dns_stream_vtable = @import("../dns_stream/vtable.zig");
const dns_stream_listener = @import("../dns_stream/length_prefixed.zig");
const dns_stream_poller_pool = @import("../dns_stream/poller_pool.zig");
const dns_stream_poller_state = @import("../dns_stream/poller_state.zig");
const listener_limits = @import("../../runtime/limits.zig");
const listener_tls = @import("../../transport/tls/listener_config.zig");
const response_body_mod = @import("../../runtime/response_body.zig");
const lifecycle = @import("../../runtime/listener/lifecycle.zig");
const stream_acceptor = @import("../../runtime/listener/stream_acceptor.zig");
const stream_connection = @import("../../runtime/listener/stream_connection.zig");
const stream_runtime = @import("../../runtime/listener/stream_runtime.zig");
const stream_vtable_runtime = @import("../../runtime/listener/stream_vtable_runtime.zig");
const platform = @import("../../platform/mod.zig");
const connection_resources = @import("connection_resources.zig");
const handshake = @import("handshake.zig");

const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "listener.dot";

const IncomingQueue = shared_queue.Queue(stream_acceptor.AcceptedConnectionJob);

const Phase = enum {
    handshaking,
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
    allocator: std.mem.Allocator,
    poller: *Poller,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    tls_session: TLSSession,
    peer_addr: dns_resolve.Address,
    phase: Phase = .handshaking,
    slot_index: ?usize = null,
    all_link: @import("../../runtime/intrusive_list.zig").Link(@This()) = .{},
    deadline_ns: ?u64 = null,
    wait_write: bool = false,
    handshake_done: bool = false,
    socket_owned: bool = true,
    admission: ?*@import("../../runtime/capacity.zig").Capacity = null,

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
    request_count: u64 = 0,
    operation: query_operation.Operation = query_operation.Operation.init(),

    receiver: ?ResultQueue.Receiver = null,
    query_refs: std.atomic.Value(usize) = .init(0),
    closed: std.atomic.Value(bool) = .init(false),
    reaped: std.atomic.Value(bool) = .init(false),

    const Resources = connection_resources.Handler(struct {
        pub const Conn = Connection;
        pub const TLSSession = @import("../../transport/tls/context.zig").TLSSession;
    });

    pub const init = Resources.init;
    const socketFd = Resources.socketFd;
    pub const cleanupResponse = Resources.cleanupResponse;
    pub const setReadInterest = Resources.setReadInterest;
    pub const setWriteInterest = Resources.setWriteInterest;

    pub fn deinitResources(self: *Connection) void {
        std.debug.assert(self.receiver == null);
        Resources.deinitResources(self);
    }
};

const PollerStats = runtime_common.stream_stats.StreamPollerStats;

const Flow = dns_stream_query_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const protocol_log = "dot";
    pub const Poller = DotPoller;
    pub const Conn = Connection;
    pub const Address = dns_resolve;
    pub const ResultEvent = AsyncResultEvent;

    pub const driveResponse = driveConnection;
    pub const appendCompletion = appendAsyncCompletion;
    pub const updatePollRegistration = refreshRegistration;
    pub const closeConnection = closeStream;
    pub const finalizeClosedConnection = finalizeStream;
});
const HandshakeFlow = handshake.Handler(struct {
    pub const scope = SCOPE;
    pub const Poller = DotPoller;
    pub const Conn = Connection;
    pub const Address = dns_resolve;

    pub const updatePollRegistration = refreshRegistration;
    pub const closeConnection = closeStream;
});

const DOT_STREAM_VTABLE = dns_stream_vtable.make(struct {
    pub const Poller = DotPoller;
    pub const Conn = Connection;

    pub fn currentState(conn: *Connection) stream_connection.StreamConnectionState {
        return .{
            .socket_fd = conn.socketFd(),
            .peer_addr = conn.peer_addr,
            .interest = if (conn.phase == .waiting_query) .none() else if (conn.wait_write) .writable() else .readable(),
            .deadline_ns = conn.deadline_ns,
            .closed = conn.closed.load(.acquire),
        };
    }

    pub const driveReadable = driveConnection;

    pub const driveWritable = driveConnection;

    pub fn startClose(poller: *DotPoller, conn: *Connection, reason: stream_connection.StreamCloseReason) void {
        if (!conn.closed.swap(true, .acq_rel)) {
            poller.stats.noteClose(reason, conn.request_count);
            if (metrics_registry.metricsCollector()) |collector| {
                collector.noteConnectionClosed(conn.listener_name, metrics_lib.ListenerCloseReason.fromStreamReason(reason));
            }
        }
        conn.operation.cancel();
        Connection.Resources.closeTransport(conn);
        conn.deadline_ns = null;
        conn.cleanupResponse();
    }
});

const Poller = dns_stream_poller_state.Poller(struct {
    pub const has_tls_ctx = true;
    pub const StreamRuntime = stream_runtime.Runtime;
    pub const Dispatcher = query_mod.Dispatcher;
    pub const TLSContext = @import("../../transport/tls/context.zig").TLSContext;
    pub const Conn = Connection;
    pub const InQueue = IncomingQueue;
    pub const ResQueue = ResultQueue;
    pub const MboxEvent = MailboxEvent;
    pub const AsyncEvent = AsyncResultEvent;
    pub const Stats = PollerStats;

    pub const scope = SCOPE;
    pub const protocol = "DoT";
    pub const vtable = DOT_STREAM_VTABLE;
    pub const initIncoming = initIncomingConnection;
    pub const appendIncoming = appendIncomingConnection;
    pub const timeoutLabel = timeoutReasonLabel;
    pub const QueryFlow = Flow;
});
const DotPoller = Poller;

const PollerPool = dns_stream_poller_pool.Pool(Poller);

pub fn run(
    addr: dns_resolve.Address,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    context: *lifecycle.Context,
    tls_config: config.types.ListenerTLSConfig,
    runtime_core: listener_limits.ListenerRuntime,
    allocator: std.mem.Allocator,
) !void {
    const runtime_tls_cfg = listener_tls.fromConfigLike(tls_config);
    var tls_ctx = try listener_tls.initServerTlsContext(allocator, listener_name, runtime_tls_cfg, null);
    defer tls_ctx.deinit();

    try PollerPool.run(SCOPE, "DoT", addr, dispatcher, listener_name, context, runtime_core, allocator, &tls_ctx);
}

fn driveConnection(poller: *Poller, conn: *Connection) void {
    // Iterative state-machine loop avoids unbounded mutual recursion when
    // pipelined TLS plaintext queries resolve synchronously (cache/rule reply).
    var frames: usize = 0;
    while (!conn.closed.load(.acquire)) {
        switch (conn.phase) {
            .handshaking => {
                HandshakeFlow.driveHandshake(poller, conn, true) catch return;
                if (!runtime_common.stream_poller.hasLiveConnPointer(poller, conn)) return;
            },
            .reading_len, .reading_body => {
                if (frames == platform.compat.events.MAX_BATCH_EVENTS) {
                    poller.event_backend.requestWork(conn.slot_index.?) catch {
                        closeStream(poller, conn, .internal_error, "调度待处理查询失败");
                    };
                    return;
                }
                const submitted = dns_stream_listener.driveLengthPrefixedReadable(Poller, Connection, poller, conn, tlsRead, Flow.submitQuery, refreshRegistration, closeStream);
                if (!runtime_common.stream_poller.hasLiveConnPointer(poller, conn)) return;
                if (!submitted or conn.closed.load(.acquire)) return;
                frames += 1;
                if (conn.phase == .writing) continue;
                if (conn.phase == .reading_len and (conn.input.hasBuffered() or conn.tls_session.hasPendingPlaintext())) continue;
                return;
            },
            .writing => {
                dns_stream_listener.driveLengthPrefixedWritable(Poller, Connection, poller, conn, SCOPE, "dot", tlsWrite, refreshRegistration, closeStream);
                if (!runtime_common.stream_poller.hasLiveConnPointer(poller, conn)) return;
                if (conn.phase == .reading_len and (conn.input.hasBuffered() or conn.tls_session.hasPendingPlaintext())) continue;
                return;
            },
            .waiting_query => return,
        }
    }
}

fn tlsRead(conn: *Connection, buf: []u8) !usize {
    return conn.tls_session.read(buf);
}

fn tlsWrite(conn: *Connection, buf: []const u8) !usize {
    return conn.tls_session.write(buf);
}

fn appendAsyncCompletion(conn: *Connection, generation: u64, completion: upstream_operation.UpstreamCompletion) void {
    conn.poller.enqueueResult(.{ .conn = conn, .generation = generation, .completion = completion });
}

fn closeStream(poller: *Poller, conn: *Connection, close_reason: stream_connection.StreamCloseReason, reason: []const u8) void {
    stream_vtable_runtime.closeVTableConnection(Connection, poller, SCOPE, "DoT", DOT_STREAM_VTABLE, @ptrCast(poller), conn, close_reason, reason);
}

fn finalizeStream(poller: *Poller, conn: *Connection) void {
    stream_vtable_runtime.finalizeVTableConnection(Connection, poller, DOT_STREAM_VTABLE, @ptrCast(poller), conn);
}

fn refreshRegistration(poller: *Poller, conn: *Connection) !void {
    try stream_vtable_runtime.refreshVTablePollRegistration(Connection, poller, DOT_STREAM_VTABLE, @ptrCast(poller), conn);
    if (conn.phase == .reading_len and (conn.input.hasBuffered() or conn.tls_session.hasPendingPlaintext())) try poller.event_backend.requestWork(conn.slot_index.?);
}

fn initIncomingConnection(poller: *Poller, job: stream_acceptor.AcceptedConnectionJob) !*Connection {
    const conn = Connection.init(poller.allocator, poller, poller.dispatcher, poller.listener_name, poller.tls_ctx, job.sock, job.peer_addr) catch |err| {
        logger.err(SCOPE, "分配连接状态失败: protocol=dot error={s}", .{@errorName(err)});
        compat_socket.close(job.sock);
        return err;
    };
    conn.admission = job.admission;
    return conn;
}

fn appendIncomingConnection(poller: *Poller, conn: *Connection) !void {
    stream_vtable_runtime.appendVTableConnection(Connection, poller, DOT_STREAM_VTABLE, poller, conn) catch |err| {
        logger.err(SCOPE, "注册连接失败: protocol=dot error={s}", .{@errorName(err)});
        return err;
    };

    poller.stats.noteAccepted(poller.all_conns.len);
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteConnectionAccepted(conn.listener_name);
    }
}

fn timeoutReasonLabel(conn: *Connection) []const u8 {
    return if (conn.phase == .handshaking) "握手超时" else "连接超时";
}
