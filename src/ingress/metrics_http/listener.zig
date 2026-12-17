// ingress/metrics_http/listener.zig - Metrics HTTP 管理端口监听器

const std = @import("std");
const platform = @import("../../platform/mod.zig");
const runtime_queue = @import("../../runtime/queue.zig");
const runtime_poller_pool = @import("../../runtime/poller_pool.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const listener_limits = @import("../../runtime/limits.zig");
const runtime_threading = @import("../../runtime/threading.zig");
const stream_acceptor = @import("../../runtime/listener/stream_acceptor.zig");
const stream_connection = @import("../../runtime/listener/stream_connection.zig");
const stream_runtime = @import("../../runtime/listener/stream_runtime.zig");
const runtime_startup = @import("../../runtime/startup_latch.zig");
const BackendDiagnostics = @import("../../observability/event_backend.zig").Tracker;
const logger = @import("../../observability/logger.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const http_response = @import("response.zig");

const compat_net = platform.compat.net;
const compat_signal = platform.compat.signal;
const compat_socket = platform.compat.socket;
const compat_time = platform.compat.time;
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "listener.metrics_http";
const METRICS_WORKER_COUNT: usize = 1;
const METRICS_QUERY_CONCURRENCY: usize = 128;
const CLIENT_IO_TIMEOUT_MS: u64 = 5 * std.time.ms_per_s;

const owner_loop = @import("../../runtime/owner_loop.zig");
const Owner = owner_loop.OwnerLoop(platform.compat.events.Backend, void);

const IncomingQueue = runtime_queue.ResultQueue(stream_acceptor.AcceptedConnectionJob);

const Phase = enum {
    reading,
    writing,
};

const Connection = struct {
    admission: ?*@import("../../runtime/capacity.zig").Capacity = null,
    allocator: std.mem.Allocator,
    collector: *metrics_lib.MetricsCollector,
    // Borrowed after adoption; only OwnerLoop closes the registered socket.
    socket_fd: compat_socket.socket_t,
    phase: Phase = .reading,
    object: owner_loop.ObjectId = undefined,
    watch: owner_loop.WatchId = undefined,
    deadline_ns: ?u64 = null,
    req_buf: [4096]u8 = undefined,
    req_len: usize = 0,
    response: std.ArrayList(u8) = .empty,
    response_off: usize = 0,
    request_count: usize = 0,
    closed: bool = false,

    fn init(allocator: std.mem.Allocator, poller: *Poller, sock: compat_socket.socket_t) !*Connection {
        const self = try allocator.create(Connection);
        self.* = .{
            .allocator = allocator,
            .collector = poller.collector,
            .socket_fd = sock,
            .deadline_ns = runtime_common.deadline.afterMs(CLIENT_IO_TIMEOUT_MS),
        };
        return self;
    }

    pub fn deinitResources(self: *Connection) void {
        self.response.deinit(self.allocator);
    }
};

const Poller = struct {
    allocator: std.mem.Allocator,
    runtime: *stream_runtime.Runtime,
    poller_id: usize,
    collector: *metrics_lib.MetricsCollector,
    owner: Owner,
    incoming: IncomingQueue,
    connections: []?*Connection,
    active: usize = 0,
    stats: runtime_common.stream_stats.StreamPollerStats = .{},
    thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),

    fn init(self: *Poller, allocator: std.mem.Allocator, runtime: *stream_runtime.Runtime, poller_id: usize, collector: *metrics_lib.MetricsCollector) !void {
        var incoming = try IncomingQueue.init(allocator, METRICS_QUERY_CONCURRENCY);
        errdefer incoming.deinit();
        var owner = try Owner.init(allocator, METRICS_QUERY_CONCURRENCY, METRICS_QUERY_CONCURRENCY);
        errdefer owner.deinit();
        owner.attachWaitMetrics(&collector.management_wait);
        const connections = try allocator.alloc(?*Connection, METRICS_QUERY_CONCURRENCY);
        @memset(connections, null);
        self.* = .{ .allocator = allocator, .runtime = runtime, .poller_id = poller_id, .collector = collector, .owner = owner, .incoming = incoming, .connections = connections };
    }

    pub fn start(self: *Poller) !void {
        self.thread = try runtime_threading.spawn(pollerMain, .{self});
    }

    /// The acceptor has stopped publishing before pool shutdown reaches this call.
    pub fn stop(self: *Poller) void {
        self.stopping.store(true, .seq_cst);
        if (self.thread) |thread| {
            self.owner.wake() catch platform.compat.process.terminateFailure();
            thread.join();
            self.thread = null;
        }
        stream_acceptor.drainAcceptedQueue(&self.incoming);
        self.incoming.deinit();
        self.owner.deinit();
        self.allocator.free(self.connections);
    }

    pub fn submitIncoming(self: *Poller, job: stream_acceptor.AcceptedConnectionJob) !void {
        if (self.stopping.load(.seq_cst)) return error.Stopping;
        switch (self.incoming.push(job)) {
            .queued => {},
            .full => {
                self.runtime.runtime_metrics.noteAdmissionRejectedIngressQueue();
                return error.QueueFull;
            },
            .failed => return error.OutOfMemory,
        }
        // Publication already owns the accepted socket; a failed wake cannot return it.
        self.owner.wake() catch platform.compat.process.terminateFailure();
    }
};

const PollerPool = struct {
    allocator: std.mem.Allocator,
    pollers: []Poller = &[_]Poller{},
    rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    fn init(
        self: *PollerPool,
        allocator: std.mem.Allocator,
        runtime: *stream_runtime.Runtime,
        runtime_budget: listener_limits.ListenerRuntime,
        collector: *metrics_lib.MetricsCollector,
    ) !void {
        self.* = .{ .allocator = allocator };
        runtime.runtime_metrics.noteAdmissionHardCaps(
            runtime_budget.capacity,
            0,
        );

        try runtime_poller_pool.initPollerPool(self, allocator, runtime_budget.workers, .{
            .allocator = allocator,
            .runtime = runtime,
            .collector = collector,
        }, struct {
            fn f(poller: *Poller, poller_id: usize, init_ctx: anytype) !void {
                try poller.init(init_ctx.allocator, init_ctx.runtime, poller_id, init_ctx.collector);
            }
        }.f);
    }

    pub fn stop(self: *PollerPool) void {
        runtime_poller_pool.stopPollerPool(self);
    }

    fn submit(self: *PollerPool, job: stream_acceptor.AcceptedConnectionJob) !void {
        return runtime_poller_pool.submitRoundRobinJob(self, job);
    }
};

pub fn runWithStartupLatch(
    addr: dns_resolve.Address,
    collector: *metrics_lib.MetricsCollector,
    startup_latch: *runtime_startup.StartupLatch,
    allocator: std.mem.Allocator,
) !void {
    const runtime_budget = listener_limits.ListenerRuntime{ .workers = METRICS_WORKER_COUNT, .capacity = METRICS_QUERY_CONCURRENCY };
    var connections: @import("../../runtime/capacity.zig").Capacity = .{ .limit = METRICS_QUERY_CONCURRENCY };
    var runtime = try stream_runtime.Runtime.init(allocator, .{
        .poller_count = runtime_budget.workers,
        .idle_timeout_cap_ms = CLIENT_IO_TIMEOUT_MS,
    }, &connections);
    defer runtime.deinit();

    try stream_runtime.runPollerPoolRuntime(PollerPool, &runtime, SCOPE, "metrics_http", addr, "metrics_http", startup_latch, .{
        .allocator = allocator,
        .runtime = &runtime,
        .runtime_budget = runtime_budget,
        .collector = collector,
    }, struct {
        fn f(pool: *PollerPool, init_ctx: anytype) !void {
            try pool.init(init_ctx.allocator, init_ctx.runtime, init_ctx.runtime_budget, init_ctx.collector);
        }
    }.f);
}

pub fn run(addr: dns_resolve.Address, collector: *metrics_lib.MetricsCollector, allocator: std.mem.Allocator) !void {
    var startup_latch = try runtime_startup.StartupLatch.init();
    defer startup_latch.deinit();

    try runWithStartupLatch(addr, collector, &startup_latch, allocator);
}

pub fn runSafeWithStartupLatch(
    addr: dns_resolve.Address,
    collector: *metrics_lib.MetricsCollector,
    startup_latch: *runtime_startup.StartupLatch,
    allocator: std.mem.Allocator,
) void {
    runWithStartupLatch(addr, collector, startup_latch, allocator) catch |err| {
        logger.err(SCOPE, "Metrics HTTP 管理端口启动失败: error={s}", .{@errorName(err)});
        if (startup_latch.ready_count.load(.acquire) == 0) {
            startup_latch.markFailed();
        }
        compat_signal.requestFailure();
    };
}

fn pollerMain(poller: *Poller) void {
    runOwner(poller) catch |err| {
        logger.err(SCOPE, "metrics owner 失败: error={s}", .{@errorName(err)});
        // A failed backend cannot prove socket retirement; retain its storage until exit.
        platform.compat.process.terminateFailure();
    };
}

fn runOwner(poller: *Poller) !void {
    var diagnostics: BackendDiagnostics = .{};
    _ = diagnostics.report(SCOPE, "metrics_http", poller.poller_id, poller.owner.backend.info());
    defer _ = diagnostics.report(SCOPE, "metrics_http", poller.poller_id, poller.owner.backend.info());
    var stop_started = false;
    while (true) {
        processIncoming(poller);
        if (poller.stopping.load(.seq_cst) and !stop_started) {
            for (poller.connections) |maybe| if (maybe) |conn| closeConnection(poller, conn, .stopping, "listener stopping");
            stop_started = true;
        }
        while (poller.owner.nextReady()) |ready| {
            const conn = poller.connections[ready.id.slot] orelse continue;
            if (!std.meta.eql(conn.object, ready.id)) return error.StaleMetricsConnection;
            var retired = false;
            var flags: platform.compat.events.Flags = .{};
            while (try poller.owner.nextWatchEvent(ready.id)) |event| switch (event.result) {
                .detached => unreachable,
                .closed => retired = true,
                .ready => |observed| flags = observed,
            };
            if (retired) {
                try poller.owner.releaseObject(conn.object);
                poller.connections[ready.id.slot] = null;
                poller.active -= 1;
                _ = poller.runtime.runtime_metrics.active_units.fetchSub(1, .acq_rel);
                stream_connection.destroy(conn);
                continue;
            }
            if (conn.closed) continue;
            if (ready.reasons.timer) {
                closeConnection(poller, conn, .timeout, "连接超时");
                continue;
            }
            if (ready.reasons.work or flags.read or flags.terminal or flags.failed) driveReadable(poller, conn);
            if (ready.reasons.work or flags.write or flags.terminal or flags.failed or conn.phase == .writing) driveWritable(poller, conn);
            if (!conn.closed) {
                poller.owner.setInterest(conn.watch, .{ .read = conn.phase == .reading, .write = conn.phase == .writing }) catch |err| {
                    closeConnection(poller, conn, .internal_error, @errorName(err));
                    continue;
                };
                try poller.owner.setDeadline(conn.object, conn.deadline_ns);
            }
        }
        if (stop_started and poller.active == 0 and poller.incoming.len() == 0) break;
        _ = diagnostics.report(SCOPE, "metrics_http", poller.poller_id, poller.owner.backend.info());
        _ = try poller.owner.wait(if (poller.incoming.len() == 0) -1 else 0);
        _ = diagnostics.report(SCOPE, "metrics_http", poller.poller_id, poller.owner.backend.info());
    }
    runtime_common.stream_stats.logStreamPollerStats(SCOPE, "metrics_http", poller.poller_id, &poller.stats);
}

fn processIncoming(poller: *Poller) void {
    var jobs: [32]stream_acceptor.AcceptedConnectionJob = undefined;
    for (jobs[0..poller.incoming.drainTo(&jobs)]) |job| {
        if (poller.stopping.load(.seq_cst)) {
            compat_socket.close(job.sock);
            if (job.admission) |admission| admission.release();
            continue;
        }
        const conn = Connection.init(poller.allocator, poller, job.sock) catch {
            compat_socket.close(job.sock);
            if (job.admission) |admission| admission.release();
            continue;
        };
        conn.admission = job.admission;
        const object = poller.owner.createObject() catch {
            poller.runtime.runtime_metrics.noteAdmissionRejectedConnection();
            compat_socket.close(job.sock);
            stream_connection.destroy(conn);
            continue;
        };
        const watch = poller.owner.adoptSocket(object, job.sock) catch {
            poller.owner.releaseObject(object) catch platform.compat.process.terminateFailure();
            compat_socket.close(job.sock);
            stream_connection.destroy(conn);
            continue;
        };
        conn.object = object;
        conn.watch = watch;
        poller.connections[object.slot] = conn;
        poller.active += 1;
        _ = poller.runtime.runtime_metrics.active_units.fetchAdd(1, .acq_rel);
        poller.stats.noteAccepted(poller.active);
        poller.owner.setInterest(watch, .{ .read = true }) catch |err| {
            closeConnection(poller, conn, .internal_error, @errorName(err));
            continue;
        };
        poller.owner.setDeadline(object, conn.deadline_ns) catch platform.compat.process.terminateFailure();
    }
}

fn driveReadable(poller: *Poller, conn: *Connection) void {
    while (!conn.closed and conn.phase == .reading) {
        const search_start = conn.req_len -| 3;
        const n = compat_net.recv(conn.socket_fd, conn.req_buf[conn.req_len..], 0) catch |err| {
            if (err == error.WouldBlock) return;
            closeConnection(poller, conn, driveErrorReason(err), @errorName(err));
            return;
        };
        if (n == 0) {
            closeConnection(poller, conn, .peer_eof, "对端 EOF");
            return;
        }

        conn.req_len += n;
        conn.deadline_ns = runtime_common.deadline.afterMs(CLIENT_IO_TIMEOUT_MS);
        if (std.mem.find(u8, conn.req_buf[search_start..conn.req_len], "\r\n\r\n") == null) {
            if (conn.req_len == conn.req_buf.len) {
                http_response.prepareHeaderTooLarge(conn.allocator, &conn.response, &conn.response_off) catch {
                    closeConnection(poller, conn, .internal_error, "构造 header too large 响应失败");
                    return;
                };
                conn.phase = .writing;
                return;
            }
            continue;
        }

        http_response.prepareResponse(conn.allocator, &conn.response, &conn.response_off, conn.collector, conn.req_buf[0..conn.req_len], SCOPE) catch |err| {
            logger.err(SCOPE, "构造 metrics HTTP 响应失败: error={s}", .{@errorName(err)});
            closeConnection(poller, conn, .internal_error, "构造响应失败");
            return;
        };
        conn.request_count += 1;
        poller.stats.noteRequest();
        conn.phase = .writing;
        return;
    }
}

fn driveWritable(poller: *Poller, conn: *Connection) void {
    while (!conn.closed and conn.phase == .writing) {
        if (conn.response_off >= conn.response.items.len) {
            closeConnection(poller, conn, .completed, "响应完成");
            return;
        }

        const n = compat_net.send(conn.socket_fd, conn.response.items[conn.response_off..], 0) catch |err| {
            if (err == error.WouldBlock) return;
            closeConnection(poller, conn, driveErrorReason(err), @errorName(err));
            return;
        };
        if (n == 0) {
            closeConnection(poller, conn, .write_error, "写入响应失败");
            return;
        }
        conn.response_off += n;
        conn.deadline_ns = runtime_common.deadline.afterMs(CLIENT_IO_TIMEOUT_MS);
    }
}

fn closeConnection(poller: *Poller, conn: *Connection, reason: stream_connection.StreamCloseReason, _: []const u8) void {
    if (conn.closed) return;
    conn.closed = true;
    poller.stats.noteClose(reason, conn.request_count);
    conn.deadline_ns = null;
    poller.owner.setDeadline(conn.object, null) catch platform.compat.process.terminateFailure();
    poller.owner.closeSocket(conn.watch) catch platform.compat.process.terminateFailure();
}

fn driveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
    return switch (err) {
        error.EndOfStream, error.ConnectionReset => .peer_eof,
        error.BrokenPipe => .write_error,
        else => .internal_error,
    };
}
