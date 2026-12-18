// ingress/metrics_http/listener.zig - Metrics HTTP 管理端口监听器（单线程事件循环 + 进程指标采样）

const std = @import("std");
const platform = @import("../../platform/mod.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const stream_acceptor = @import("../../runtime/listener/stream_acceptor.zig");
const stream_connection = @import("../../runtime/listener/stream_connection.zig");
const runtime_startup = @import("../../runtime/startup_latch.zig");
const BackendDiagnostics = @import("../../observability/event_backend.zig").Tracker;
const logger = @import("../../observability/logger.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const metrics_process = @import("../../observability/metrics_process.zig");
const http_response = @import("response.zig");

const compat_net = platform.compat.net;
const compat_signal = platform.compat.signal;
const compat_socket = platform.compat.socket;
const compat_time = platform.compat.time;
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "listener.metrics_http";
const METRICS_QUERY_CONCURRENCY: usize = 128;
const OWNER_CAPACITY: u32 = METRICS_QUERY_CONCURRENCY + 2;
const CLIENT_IO_TIMEOUT_MS: u64 = 5 * std.time.ms_per_s;
const STOPLESS_POLL_TIMEOUT_MS: i32 = 250;
const FD_EXHAUSTION_BACKOFF_NS: u64 = 50 * std.time.ns_per_ms;

const owner_loop = @import("../../runtime/owner_loop.zig");
const Owner = owner_loop.OwnerLoop(platform.compat.events.Backend, void);

const Phase = enum {
    reading,
    writing,
};

const Connection = struct {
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

    fn init(allocator: std.mem.Allocator, collector: *metrics_lib.MetricsCollector, sock: compat_socket.socket_t) !*Connection {
        const self = try allocator.create(Connection);
        self.* = .{
            .allocator = allocator,
            .collector = collector,
            .socket_fd = sock,
            .deadline_ns = runtime_common.deadline.afterMs(CLIENT_IO_TIMEOUT_MS),
        };
        return self;
    }

    fn destroy(self: *Connection) void {
        const allocator = self.allocator;
        self.deinitResources();
        allocator.destroy(self);
    }

    pub fn deinitResources(self: *Connection) void {
        self.response.deinit(self.allocator);
    }
};

const ServerLoop = struct {
    allocator: std.mem.Allocator,
    collector: *metrics_lib.MetricsCollector,
    owner: Owner,
    connections: []?*Connection,
    server_sock: compat_socket.socket_t,
    server_object: owner_loop.ObjectId,
    server_watch: owner_loop.WatchId,
    server_retired: bool = false,
    stop_object: ?owner_loop.ObjectId = null,
    stop_watch: ?owner_loop.WatchId = null,
    stop_retired: bool = true,
    active: usize = 0,
    accept_backoff_until_ns: ?u64 = null,
    stats: runtime_common.stream_stats.StreamPollerStats = .{},

    fn init(
        allocator: std.mem.Allocator,
        collector: *metrics_lib.MetricsCollector,
        server_sock: compat_socket.socket_t,
    ) !ServerLoop {
        var owner = try Owner.init(allocator, OWNER_CAPACITY, OWNER_CAPACITY);
        errdefer owner.deinit();
        owner.attachWaitMetrics(&collector.management_wait);

        const connections = try allocator.alloc(?*Connection, OWNER_CAPACITY);
        errdefer allocator.free(connections);
        @memset(connections, null);

        const server_object = try owner.createObject();
        errdefer owner.releaseObject(server_object) catch platform.compat.process.terminateFailure();
        const server_watch = try owner.adoptSocket(server_object, server_sock);
        errdefer retireDetached(&owner, server_object, server_watch) catch platform.compat.process.terminateFailure();
        try owner.setInterest(server_watch, .{ .read = true });

        var stop_object: ?owner_loop.ObjectId = null;
        var stop_watch: ?owner_loop.WatchId = null;
        var stop_retired = true;
        if (compat_signal.stopWakeupFd()) |stop_fd| {
            const obj = try owner.createObject();
            errdefer owner.releaseObject(obj) catch platform.compat.process.terminateFailure();
            const watch = try owner.adoptSocket(obj, stop_fd);
            errdefer retireDetached(&owner, obj, watch) catch platform.compat.process.terminateFailure();
            try owner.setInterest(watch, .{ .read = true });
            stop_object = obj;
            stop_watch = watch;
            stop_retired = false;
        }

        return .{
            .allocator = allocator,
            .collector = collector,
            .owner = owner,
            .connections = connections,
            .server_sock = server_sock,
            .server_object = server_object,
            .server_watch = server_watch,
            .stop_object = stop_object,
            .stop_watch = stop_watch,
            .stop_retired = stop_retired,
        };
    }

    fn deinit(self: *ServerLoop) void {
        self.owner.deinit();
        self.allocator.free(self.connections);
    }

    fn run(self: *ServerLoop) !void {
        var diagnostics: BackendDiagnostics = .{};
        _ = diagnostics.report(SCOPE, "metrics_http", 0, self.owner.backend.info());
        defer _ = diagnostics.report(SCOPE, "metrics_http", 0, self.owner.backend.info());

        var stop_started = false;
        var next_sample_ns = compat_time.monotonicNs() + metrics_process.PROCESS_SAMPLE_INTERVAL_NS;

        while (true) {
            const now_ns = compat_time.monotonicNs();
            if (!stop_started and now_ns >= next_sample_ns) {
                self.collector.process_sampler.recordCpuSample();
                next_sample_ns = compat_time.monotonicNs() + metrics_process.PROCESS_SAMPLE_INTERVAL_NS;
            }

            if (compat_signal.shouldStop() and !stop_started) {
                self.beginStop();
                stop_started = true;
            }

            if (!stop_started) {
                if (self.accept_backoff_until_ns) |until_ns| {
                    if (now_ns >= until_ns) {
                        self.accept_backoff_until_ns = null;
                        self.owner.setInterest(self.server_watch, .{ .read = true }) catch |err| return err;
                    }
                }
            }

            while (self.owner.nextReady()) |ready| {
                if (std.meta.eql(ready.id, self.server_object)) {
                    try self.handleServerReady(ready.id, stop_started);
                    continue;
                }
                if (self.stop_object) |stop_obj| {
                    if (std.meta.eql(ready.id, stop_obj)) {
                        try self.handleStopReady(ready.id);
                        continue;
                    }
                }
                try self.handleClientReady(ready);
            }

            if (compat_signal.shouldStop() and !stop_started) continue;
            if (stop_started and self.server_retired and self.stop_retired and self.active == 0) break;

            const timeout_ms = self.computeWaitTimeoutMs(stop_started, next_sample_ns);
            _ = diagnostics.report(SCOPE, "metrics_http", 0, self.owner.backend.info());
            _ = self.owner.wait(timeout_ms) catch |err| {
                if (err == error.Interrupted) continue;
                return err;
            };
            _ = diagnostics.report(SCOPE, "metrics_http", 0, self.owner.backend.info());
        }

        runtime_common.stream_stats.logStreamPollerStats(SCOPE, "metrics_http", 0, &self.stats);
    }

    fn computeWaitTimeoutMs(self: *const ServerLoop, stop_started: bool, next_sample_ns: u64) i32 {
        if (stop_started) return -1;
        const now_ns = compat_time.monotonicNs();
        var wait_ns = next_sample_ns -| now_ns;
        if (self.accept_backoff_until_ns) |until_ns| {
            wait_ns = @min(wait_ns, until_ns -| now_ns);
        }
        const timeout_ms = compat_time.pollTimeoutMs(wait_ns);
        if (self.stop_object == null) return @min(timeout_ms, STOPLESS_POLL_TIMEOUT_MS);
        return timeout_ms;
    }

    fn beginStop(self: *ServerLoop) void {
        if (!self.server_retired) {
            self.owner.closeSocket(self.server_watch) catch platform.compat.process.terminateFailure();
        }
        if (self.stop_watch) |watch| {
            if (!self.stop_retired) {
                self.owner.detachSocket(watch) catch platform.compat.process.terminateFailure();
            }
        }
        for (self.connections) |maybe| {
            if (maybe) |conn| self.closeConnection(conn, .stopping, "listener stopping");
        }
    }

    fn handleServerReady(self: *ServerLoop, id: owner_loop.ObjectId, stop_started: bool) !void {
        var retired = false;
        var readable = false;
        var failed = false;
        while (try self.owner.nextWatchEvent(id)) |event| switch (event.result) {
            .detached => unreachable,
            .closed => retired = true,
            .ready => |flags| {
                readable = readable or flags.read;
                failed = failed or flags.failed;
            },
        };
        if (retired) {
            try self.owner.releaseObject(self.server_object);
            self.server_retired = true;
            return;
        }
        if (stop_started) return;
        if (failed) return error.ListenerRuntimeFailed;
        if (readable) try self.acceptPending();
    }

    fn handleStopReady(self: *ServerLoop, id: owner_loop.ObjectId) !void {
        var detached = false;
        while (try self.owner.nextWatchEvent(id)) |event| switch (event.result) {
            .detached => detached = true,
            .closed => unreachable,
            .ready => {},
        };
        if (detached) {
            try self.owner.releaseObject(id);
            self.stop_retired = true;
        }
    }

    fn acceptPending(self: *ServerLoop) !void {
        var peer_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
        var peer_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);

        while (!compat_signal.shouldStop()) {
            peer_len = @sizeOf(compat_socket.sockaddr_storage);
            const client_sock = compat_socket.acceptNonBlockingCloseOnExec(self.server_sock, @ptrCast(&peer_storage), &peer_len) catch |err| {
                if (err == error.WouldBlock) break;
                if (err == error.Interrupted) continue;
                if (err == error.ConnectionAborted) continue;
                if (err == error.ProcessFdQuotaExceeded or err == error.SystemFdQuotaExceeded or err == error.SystemResources) {
                    logger.warn(SCOPE, "metrics accept 遇到资源不足，短暂退避: error={s}", .{@errorName(err)});
                    self.accept_backoff_until_ns = compat_time.monotonicNs() + FD_EXHAUSTION_BACKOFF_NS;
                    self.owner.setInterest(self.server_watch, .{ .read = false }) catch {};
                    break;
                }
                return err;
            };
            compat_socket.setTcpNoDelay(client_sock, true) catch {};
            self.admitClient(client_sock);
        }
    }

    fn admitClient(self: *ServerLoop, client_sock: compat_socket.socket_t) void {
        if (self.active >= METRICS_QUERY_CONCURRENCY) {
            compat_socket.close(client_sock);
            return;
        }
        const conn = Connection.init(self.allocator, self.collector, client_sock) catch {
            compat_socket.close(client_sock);
            return;
        };
        const object = self.owner.createObject() catch {
            compat_socket.close(client_sock);
            conn.destroy();
            return;
        };
        const watch = self.owner.adoptSocket(object, client_sock) catch {
            self.owner.releaseObject(object) catch platform.compat.process.terminateFailure();
            compat_socket.close(client_sock);
            conn.destroy();
            return;
        };
        conn.object = object;
        conn.watch = watch;
        self.connections[object.slot] = conn;
        self.active += 1;
        self.stats.noteAccepted(self.active);
        self.owner.setInterest(watch, .{ .read = true }) catch |err| {
            self.closeConnection(conn, .internal_error, @errorName(err));
            return;
        };
        self.owner.setDeadline(object, conn.deadline_ns) catch platform.compat.process.terminateFailure();
    }

    fn handleClientReady(self: *ServerLoop, ready: owner_loop.ReadyObject) !void {
        const conn = self.connections[ready.id.slot] orelse return;
        if (!std.meta.eql(conn.object, ready.id)) return error.StaleMetricsConnection;

        var retired = false;
        var flags: platform.compat.events.Flags = .{};
        while (try self.owner.nextWatchEvent(ready.id)) |event| switch (event.result) {
            .detached => unreachable,
            .closed => retired = true,
            .ready => |observed| flags = observed,
        };
        if (retired) {
            try self.owner.releaseObject(conn.object);
            self.connections[ready.id.slot] = null;
            self.active -= 1;
            conn.destroy();
            return;
        }
        if (conn.closed) return;
        if (ready.reasons.timer) {
            self.closeConnection(conn, .timeout, "连接超时");
            return;
        }
        if (ready.reasons.work or flags.read or flags.terminal or flags.failed) self.driveReadable(conn);
        if (ready.reasons.work or flags.write or flags.terminal or flags.failed or conn.phase == .writing) self.driveWritable(conn);
        if (!conn.closed) {
            self.owner.setInterest(conn.watch, .{ .read = conn.phase == .reading, .write = conn.phase == .writing }) catch |err| {
                self.closeConnection(conn, .internal_error, @errorName(err));
                return;
            };
            try self.owner.setDeadline(conn.object, conn.deadline_ns);
        }
    }

    fn driveReadable(self: *ServerLoop, conn: *Connection) void {
        while (!conn.closed and conn.phase == .reading) {
            const search_start = conn.req_len -| 3;
            const n = compat_net.recv(conn.socket_fd, conn.req_buf[conn.req_len..], 0) catch |err| {
                if (err == error.WouldBlock) return;
                self.closeConnection(conn, driveErrorReason(err), @errorName(err));
                return;
            };
            if (n == 0) {
                self.closeConnection(conn, .peer_eof, "对端 EOF");
                return;
            }

            conn.req_len += n;
            conn.deadline_ns = runtime_common.deadline.afterMs(CLIENT_IO_TIMEOUT_MS);
            if (std.mem.find(u8, conn.req_buf[search_start..conn.req_len], "\r\n\r\n") == null) {
                if (conn.req_len == conn.req_buf.len) {
                    http_response.prepareHeaderTooLarge(conn.allocator, &conn.response, &conn.response_off) catch {
                        self.closeConnection(conn, .internal_error, "构造 header too large 响应失败");
                        return;
                    };
                    conn.phase = .writing;
                    return;
                }
                continue;
            }

            http_response.prepareResponse(conn.allocator, &conn.response, &conn.response_off, conn.collector, conn.req_buf[0..conn.req_len], SCOPE) catch |err| {
                logger.err(SCOPE, "构造 metrics HTTP 响应失败: error={s}", .{@errorName(err)});
                self.closeConnection(conn, .internal_error, "构造响应失败");
                return;
            };
            conn.request_count += 1;
            self.stats.noteRequest();
            conn.phase = .writing;
            return;
        }
    }

    fn driveWritable(self: *ServerLoop, conn: *Connection) void {
        while (!conn.closed and conn.phase == .writing) {
            if (conn.response_off >= conn.response.items.len) {
                self.closeConnection(conn, .completed, "响应完成");
                return;
            }

            const n = compat_net.send(conn.socket_fd, conn.response.items[conn.response_off..], 0) catch |err| {
                if (err == error.WouldBlock) return;
                self.closeConnection(conn, driveErrorReason(err), @errorName(err));
                return;
            };
            if (n == 0) {
                self.closeConnection(conn, .write_error, "写入响应失败");
                return;
            }
            conn.response_off += n;
            conn.deadline_ns = runtime_common.deadline.afterMs(CLIENT_IO_TIMEOUT_MS);
        }
    }

    fn closeConnection(self: *ServerLoop, conn: *Connection, reason: stream_connection.StreamCloseReason, _: []const u8) void {
        if (conn.closed) return;
        conn.closed = true;
        self.stats.noteClose(reason, conn.request_count);
        conn.deadline_ns = null;
        self.owner.setDeadline(conn.object, null) catch platform.compat.process.terminateFailure();
        self.owner.closeSocket(conn.watch) catch platform.compat.process.terminateFailure();
    }
};

pub fn runWithStartupLatch(
    addr: dns_resolve.Address,
    collector: *metrics_lib.MetricsCollector,
    startup_latch: *runtime_startup.StartupLatch,
    allocator: std.mem.Allocator,
) !void {
    const server_sock = try stream_acceptor.createTcpServerSocket(addr, METRICS_QUERY_CONCURRENCY);
    var adopted = false;
    defer if (!adopted) compat_socket.close(server_sock);
    const bound_addr = try dns_resolve.Address.fromSocket(server_sock);

    var server = try ServerLoop.init(allocator, collector, server_sock);
    adopted = true;
    defer server.deinit();

    runtime_startup.notifyReady(SCOPE, startup_latch, "metrics_http", bound_addr, "metrics_http");
    try server.run();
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

fn retireDetached(owner: *Owner, object: owner_loop.ObjectId, watch: owner_loop.WatchId) !void {
    try owner.detachSocket(watch);
    while (true) {
        _ = try owner.wait(-1);
        while (owner.nextReady()) |_| {
            while (try owner.nextWatchEvent(object)) |event| {
                if (event.result == .detached) return;
            }
        }
    }
}

fn driveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
    return switch (err) {
        error.EndOfStream, error.ConnectionReset => .peer_eof,
        error.BrokenPipe => .write_error,
        else => .internal_error,
    };
}
