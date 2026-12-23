// DNS over TCP listener.

const std = @import("std");
const query_mod = @import("../../query/mod.zig");
const query_operation = @import("../../query/operation.zig");
const upstream_operation = @import("../../upstream/async_operation.zig");
const metrics_registry = @import("../../observability/metrics_registry.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const logger = @import("../../observability/logger.zig");
const shared_queue = @import("../../runtime/shared_queue.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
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
    request_count: u64 = 0,
    operation: query_operation.Operation = query_operation.Operation.init(),

    receiver: ?ResultQueue.Receiver = null,
    query_refs: std.atomic.Value(usize) = .init(0),
    closed: std.atomic.Value(bool) = .init(false),
    reaped: std.atomic.Value(bool) = .init(false),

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

const Flow = dns_stream_query_flow.Handler(struct {
    pub const scope = SCOPE;
    pub const protocol_log = "tcp";
    pub const Poller = TcpPoller;
    pub const Conn = Connection;
    pub const Address = dns_resolve;
    pub const ResultEvent = AsyncResultEvent;

    pub const driveResponse = writeFrame;
    pub const appendCompletion = appendAsyncCompletion;
    pub const updatePollRegistration = refreshRegistration;
    pub const closeConnection = closeStream;
    pub const finalizeClosedConnection = finalizeStream;
});

const TCP_STREAM_VTABLE = dns_stream_vtable.make(struct {
    pub const Poller = TcpPoller;
    pub const Conn = Connection;

    pub fn currentState(conn: *Connection) stream_connection.StreamConnectionState {
        return .{
            .socket_fd = conn.socket_fd,
            .peer_addr = conn.peer_addr,
            .interest = if (conn.phase == .waiting_query) .none() else if (conn.wait_write) .writable() else .readable(),
            .deadline_ns = conn.deadline_ns,
            .closed = conn.closed.load(.acquire),
        };
    }

    pub const driveReadable = readFrames;

    pub const driveWritable = writeFrame;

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

    pub const scope = SCOPE;
    pub const protocol = "TCP";
    pub const vtable = TCP_STREAM_VTABLE;
    pub const initIncoming = initIncomingConnection;
    pub const appendIncoming = appendIncomingConnection;
    pub const timeoutLabel = timeoutReasonLabel;
    pub const QueryFlow = Flow;
});
const TcpPoller = Poller;

const PollerPool = dns_stream_poller_pool.Pool(Poller);

pub fn run(
    addr: dns_resolve.Address,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    context: *lifecycle.Context,
    runtime_core: listener_limits.ListenerRuntime,
    allocator: std.mem.Allocator,
) !void {
    try PollerPool.run(SCOPE, "TCP", addr, dispatcher, listener_name, context, runtime_core, allocator, {});
}

fn readFrames(poller: *Poller, conn: *Connection) void {
    for (0..platform.compat.events.MAX_BATCH_EVENTS) |_| {
        const submitted = dns_stream_listener.driveLengthPrefixedReadable(Poller, Connection, poller, conn, plainRead, Flow.submitQuery, refreshRegistration, closeStream);
        if (!submitted or !runtime_common.stream_poller.hasLiveConnPointer(poller, conn)) return;
        if (!conn.closed.load(.acquire) and conn.phase == .writing) writeFrame(poller, conn);
        if (!runtime_common.stream_poller.hasLiveConnPointer(poller, conn)) return;
        if (conn.closed.load(.acquire) or conn.phase != .reading_len or !conn.input.hasBuffered()) return;
    }
}

fn writeFrame(poller: *Poller, conn: *Connection) void {
    dns_stream_listener.driveLengthPrefixedWritable(Poller, Connection, poller, conn, SCOPE, "tcp", plainWrite, refreshRegistration, closeStream);
}

fn plainRead(conn: *Connection, buf: []u8) !usize {
    return compat_net.recv(conn.socket_fd, buf, 0);
}

fn plainWrite(conn: *Connection, buf: []const u8) !usize {
    return compat_net.send(conn.socket_fd, buf, 0);
}

fn appendAsyncCompletion(conn: *Connection, generation: u64, completion: upstream_operation.UpstreamCompletion) void {
    conn.poller.enqueueResult(.{ .conn = conn, .generation = generation, .completion = completion });
}

fn closeStream(poller: *Poller, conn: *Connection, close_reason: stream_connection.StreamCloseReason, reason: []const u8) void {
    stream_vtable_runtime.closeVTableConnection(Connection, poller, SCOPE, "TCP", TCP_STREAM_VTABLE, @ptrCast(poller), conn, close_reason, reason);
}

fn finalizeStream(poller: *Poller, conn: *Connection) void {
    stream_vtable_runtime.finalizeVTableConnection(Connection, poller, TCP_STREAM_VTABLE, @ptrCast(poller), conn);
}

fn refreshRegistration(poller: *Poller, conn: *Connection) !void {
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
    stream_vtable_runtime.appendVTableConnection(Connection, poller, TCP_STREAM_VTABLE, poller, conn) catch |err| {
        logger.err(SCOPE, "注册连接失败: protocol=tcp error={s}", .{@errorName(err)});
        return err;
    };

    poller.stats.noteAccepted(poller.all_conns.len);
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteConnectionAccepted(conn.listener_name);
    }
    runtime_common.peer_log.logConnectionOpened(SCOPE, "TCP", conn.peer_addr);
}

fn timeoutReasonLabel(_: *Connection) []const u8 {
    return "连接超时";
}
