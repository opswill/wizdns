// Stream listener accept loop.

const std = @import("std");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const runtime_poller_pool = @import("../poller_pool.zig");

const compat_socket = platform.compat.socket;
const compat_poll = platform.compat.poll;
const compat_signal = platform.compat.signal;
const dns_resolve = platform.compat.dns_resolve;

const STOPLESS_POLL_TIMEOUT_MS: i32 = 250;
const FD_EXHAUSTION_BACKOFF_MS: i32 = 50;

fn logAcceptError(scope: []const u8, err: anyerror) void {
    switch (err) {
        error.ConnectionAborted => {
            logger.debug(scope, "accept 遇到已中止连接，继续接收后续连接", .{});
        },
        error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded => {
            logger.warn(scope, "accept 失败: reason=fd_quota_exceeded error={s}", .{@errorName(err)});
        },
        error.SystemResources => {
            logger.warn(scope, "accept 失败: reason=system_resources error={s}", .{@errorName(err)});
        },
        else => {
            logger.err(scope, "accept 失败: error={s}", .{@errorName(err)});
        },
    }
}

pub const AcceptedConnectionSubmitFn = *const fn (*anyopaque, compat_socket.socket_t, dns_resolve.Address) void;

pub const AcceptedConnectionJob = struct {
    sock: compat_socket.socket_t,
    peer_addr: dns_resolve.Address,
    accepted_at_ns: u64,
    admission: ?*@import("../capacity.zig").Capacity = null,
};

pub const ExitReason = enum { stopping, failed };

pub fn createTcpServerSocket(addr: dns_resolve.Address, listen_backlog: usize) !compat_socket.socket_t {
    const server_sock = try compat_socket.socketNonBlockingCloseOnExec(addr.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    errdefer compat_socket.close(server_sock);

    var reuse: i32 = 1;
    try compat_socket.setsockopt(server_sock, compat_socket.SOL.SOCKET, compat_socket.SO.REUSEADDR, std.mem.asBytes(&reuse));
    switch (compat_socket.enableReusePort(server_sock)) {
        .enabled => logger.debug("listener.accept", "启用 SO_REUSEPORT: protocol=stream", .{}),
        .unsupported => logger.debug("listener.accept", "SO_REUSEPORT 不可用: protocol=stream", .{}),
        .failed => logger.debug("listener.accept", "启用 SO_REUSEPORT 失败: protocol=stream", .{}),
    }
    try compat_socket.bind(server_sock, addr.sockaddrConst(), addr.getOsSockLen());
    try compat_socket.listen(server_sock, @intCast(listen_backlog));

    return server_sock;
}

pub fn acceptIntoPollers(
    server_sock: compat_socket.socket_t,
    runtime: anytype,
    poller_pool: anytype,
    scope: []const u8,
    protocol_name: []const u8,
) ExitReason {
    var backoff_accept = false;
    while (!compat_signal.shouldStop()) {
        const stop_fd = compat_signal.stopWakeupFd();
        if (backoff_accept) {
            // Transient EMFILE/ENFILE/ENOMEM: yield briefly while remaining stop-responsive instead of killing the server.
            backoff_accept = false;
            if (stop_fd) |fd| {
                var stop_only = [_]compat_poll.pollfd{.{
                    .fd = fd,
                    .events = @intCast(compat_poll.POLL.IN),
                    .revents = 0,
                }};
                _ = compat_poll.poll(&stop_only, FD_EXHAUSTION_BACKOFF_MS) catch |err| {
                    if (err == error.Interrupted) continue;
                    logger.err("listener.accept", "poll stop wakeup 失败: error={s}", .{@errorName(err)});
                    return .failed;
                };
                if (compat_poll.hasError(stop_only[0].revents)) {
                    logger.err("listener.accept", "poll 返回 stop wakeup 错误事件: revents={d}", .{stop_only[0].revents});
                    return .failed;
                }
            } else {
                var no_fds = [_]compat_poll.pollfd{.{
                    .fd = compat_poll.INVALID_FD,
                    .events = 0,
                    .revents = 0,
                }};
                _ = compat_poll.poll(&no_fds, FD_EXHAUSTION_BACKOFF_MS) catch |err| {
                    if (err == error.Interrupted) continue;
                };
            }
            continue;
        }

        var fds = [_]compat_poll.pollfd{
            .{ .fd = server_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
            .{ .fd = stop_fd orelse compat_poll.INVALID_FD, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
        };
        // Bound shutdown latency when no stop wakeup is available.
        const watched: []compat_poll.pollfd = if (stop_fd != null) fds[0..] else fds[0..1];
        const timeout: i32 = if (stop_fd != null) -1 else STOPLESS_POLL_TIMEOUT_MS;
        _ = compat_poll.poll(watched, timeout) catch |err| {
            if (err == error.Interrupted) continue;
            logger.err("listener.accept", "poll 监听 socket 失败: error={s}", .{@errorName(err)});
            return .failed;
        };
        if (compat_poll.hasError(fds[0].revents)) {
            logger.err("listener.accept", "poll 返回监听 socket 错误事件: revents={d}", .{fds[0].revents});
            return .failed;
        }
        if (stop_fd != null) {
            if (compat_poll.hasError(fds[1].revents)) {
                logger.err("listener.accept", "poll 返回 stop wakeup 错误事件: revents={d}", .{fds[1].revents});
                return .failed;
            }
            if ((fds[1].revents & compat_poll.POLL.IN) != 0) continue;
        }

        var peer_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);

        while (!compat_signal.shouldStop()) {
            var peer_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
            const client_sock = compat_socket.acceptNonBlockingCloseOnExec(server_sock, @ptrCast(&peer_storage), &peer_len) catch |err| {
                if (err == error.WouldBlock) break;
                if (err == error.Interrupted) continue;
                logAcceptError("listener.accept", err);
                if (err == error.ConnectionAborted) continue;
                if (err == error.ProcessFdQuotaExceeded or err == error.SystemFdQuotaExceeded or err == error.SystemResources) {
                    backoff_accept = true;
                    break;
                }
                return .failed;
            };
            compat_socket.setTcpNoDelay(client_sock, true) catch {};

            const peer_addr: dns_resolve.Address = .{ .storage = peer_storage, .len = peer_len };
            submitAccepted(runtime, poller_pool, scope, protocol_name, client_sock, peer_addr);
        }
    }
    return .stopping;
}

fn submitAccepted(
    runtime: anytype,
    poller_pool: anytype,
    scope: []const u8,
    protocol_name: []const u8,
    client_sock: compat_socket.socket_t,
    peer_addr: dns_resolve.Address,
) void {
    runtime.tryAdmitAcceptedConnection() catch |err| {
        logger.warn(
            scope,
            "listener admission 拒绝新连接: protocol={s} reason={s} active={d}/{d}",
            .{
                protocol_name,
                @errorName(err),
                runtime.connections.active.load(.acquire),
                runtime.connections.limit,
            },
        );
        compat_socket.close(client_sock);
        return;
    };

    const job: AcceptedConnectionJob = .{ .sock = client_sock, .peer_addr = peer_addr, .accepted_at_ns = platform.compat.time.monotonicNs(), .admission = runtime.connections };
    runtime_poller_pool.submitRoundRobinJob(poller_pool, job) catch |err| {
        if (err == error.QueueFull or err == error.QueueBudgetExceeded) {
            runtime.runtime_metrics.noteAdmissionRejectedIngressQueue();
            logger.warn(scope, "poller 注册队列回压: protocol={s} reason={s} action=close_connection", .{ protocol_name, @errorName(err) });
        } else {
            logger.err(scope, "提交连接到 poller 失败: protocol={s} error={s}", .{ protocol_name, @errorName(err) });
        }
        compat_socket.close(client_sock);
        runtime.connections.release();
    };
}

/// Init closes failed sockets; this consumer releases their credit. Success transfers both to conn.
pub fn processIncomingAccepted(
    ctx: anytype,
    queue: anytype,
    drain_list: anytype,
    comptime init_conn_fn: anytype,
    comptime append_conn_fn: anytype,
    comptime close_immediately_fn: anytype,
) void {
    std.debug.assert(drain_list.capacity != 0);
    drain_list.items.len = queue.drainTo(drain_list.allocatedSlice());

    for (drain_list.items) |job| {
        const conn = init_conn_fn(ctx, job) catch {
            if (job.admission) |admission| admission.release();
            continue;
        };
        append_conn_fn(ctx, conn) catch {
            close_immediately_fn(conn);
            continue;
        };
    }
}

/// Stop follows the last publication. No later batch may create new connections.
pub fn beginShutdown(poller: anytype) bool {
    if (!poller.stopping.load(.seq_cst) or poller.stop_closed_once) return false;
    poller.stop_closed_once = true;
    drainAcceptedQueue(&poller.incoming);
    return true;
}

/// Publishers must have stopped before final cleanup. Socket ownership is consumed here.
pub fn drainAcceptedQueue(queue: anytype) void {
    var drained: [16]AcceptedConnectionJob = undefined;
    while (true) {
        const count = queue.drainTo(&drained);
        if (count == 0) break;
        for (drained[0..count]) |job| {
            compat_socket.close(job.sock);
            if (job.admission) |admission| admission.release();
        }
    }
}
