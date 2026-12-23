// Runtime stream acceptor tests.

const std = @import("std");
const wizdns = @import("wizdns");

const stream_acceptor = wizdns.runtime.listener.stream_acceptor;
const stream_runtime = wizdns.runtime.listener.stream_runtime;
const compat_poll = wizdns.platform.compat.poll;
const compat_signal = wizdns.platform.compat.signal;
const compat_socket = wizdns.platform.compat.socket;
const compat_net = wizdns.platform.compat.net;
const compat_wakeup = wizdns.platform.compat.wakeup;
const dns_resolve = wizdns.platform.compat.dns_resolve;

const FakeAcceptedConn = struct {
    admission: ?*wizdns.runtime.capacity.Capacity = null,
    sock: compat_socket.socket_t = 0,
    appended: bool = false,
    closed_immediately: bool = false,
};

const FakeAcceptCtx = struct {
    conns: [3]FakeAcceptedConn = .{ .{}, .{}, .{} },
    appended_count: usize = 0,
};

const FakeQueue = struct {
    items: std.ArrayList(stream_acceptor.AcceptedConnectionJob) = .empty,

    fn deinit(self: *FakeQueue, allocator: std.mem.Allocator) void {
        self.items.deinit(allocator);
    }

    pub fn drainTo(self: *FakeQueue, output: []stream_acceptor.AcceptedConnectionJob) usize {
        const count = @min(output.len, self.items.items.len);
        @memcpy(output[0..count], self.items.items[0..count]);
        @memmove(self.items.items[0 .. self.items.items.len - count], self.items.items[count..]);
        self.items.items.len -= count;
        return count;
    }
};

const FakeIncomingPoller = struct {
    allocator: std.mem.Allocator,
    accepted_jobs: std.ArrayList(stream_acceptor.AcceptedConnectionJob) = .empty,
    queue_full_once: bool = false,
    queue_full_sock: ?compat_socket.socket_t = null,
    published: std.Io.Event = .unset,

    fn deinit(self: *FakeIncomingPoller) void {
        self.accepted_jobs.deinit(self.allocator);
    }

    pub fn submitIncoming(self: *FakeIncomingPoller, job: stream_acceptor.AcceptedConnectionJob) error{ QueueFull, QueueBudgetExceeded, OutOfMemory }!void {
        if (self.queue_full_once) {
            self.queue_full_once = false;
            self.queue_full_sock = job.sock;
            self.published.set(std.testing.io);
            return error.QueueFull;
        }
        try self.accepted_jobs.append(self.allocator, job);
        self.published.set(std.testing.io);
    }
};

const FakePollerPool = struct {
    allocator: std.mem.Allocator,
    pollers: []FakeIncomingPoller,
    rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    const QueueStatsPair = struct {
        ingress: wizdns.runtime.metrics.QueueMetrics = .{},
    };

    pub fn queueStats(self: *FakePollerPool) QueueStatsPair {
        var stats: QueueStatsPair = .{};
        for (self.pollers) |*poller| {
            const incoming = poller.accepted_jobs.items.len;
            stats.ingress.depth += incoming;
            if (incoming > stats.ingress.peak) stats.ingress.peak = incoming;
        }
        return stats;
    }
};

fn initAcceptedConn(ctx: *FakeAcceptCtx, job: stream_acceptor.AcceptedConnectionJob) !*FakeAcceptedConn {
    if (job.accepted_at_ns == 1) return error.TestInitFailed;
    const conn = &ctx.conns[job.accepted_at_ns];
    conn.* = .{ .sock = job.sock, .admission = job.admission };
    return conn;
}

fn appendAcceptedConn(ctx: *FakeAcceptCtx, conn: *FakeAcceptedConn) !void {
    if (conn.sock == 303) return error.TestAppendFailed;
    conn.appended = true;
    ctx.appended_count += 1;
}

fn closeAcceptedConn(conn: *FakeAcceptedConn) void {
    conn.closed_immediately = true;
    if (conn.admission) |admission| admission.release();
    conn.admission = null;
}

test "runtime.stream_acceptor: createTcpServerSocket binds listens and stays nonblocking" {
    const bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listen_fd = try stream_acceptor.createTcpServerSocket(bind_addr, 4);
    defer compat_socket.close(listen_fd);

    var empty_peer: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var empty_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
    try std.testing.expectError(error.WouldBlock, compat_socket.accept(listen_fd, @ptrCast(&empty_peer), &empty_len));

    var local_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var local_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
    try compat_socket.getsockname(listen_fd, @ptrCast(&local_storage), &local_len);
    const local_addr = dns_resolve.Address{ .storage = local_storage, .len = local_len };
    try std.testing.expect(local_addr.getPort() != 0);

    const client_fd = try compat_socket.socket(local_addr.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    defer compat_socket.close(client_fd);
    try compat_socket.connect(client_fd, local_addr.sockaddrConst(), local_addr.getOsSockLen());

    var fds = [_]compat_poll.pollfd{.{
        .fd = listen_fd,
        .events = @intCast(compat_poll.POLL.IN),
        .revents = 0,
    }};
    try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 100));

    var peer_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var peer_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
    const accepted_fd = try compat_socket.accept(listen_fd, @ptrCast(&peer_storage), &peer_len);
    defer compat_socket.close(accepted_fd);
    try std.testing.expect(peer_len != 0);
}

test "runtime.stream_acceptor: processIncomingAccepted skips init errors and closes append failures" {
    var ctx = FakeAcceptCtx{};
    var queue = FakeQueue{};
    defer queue.deinit(std.testing.allocator);

    const peer = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5300);
    var admission: wizdns.runtime.capacity.Capacity = .{ .limit = 3 };
    for (0..3) |_| try std.testing.expect(admission.tryAcquire());
    try queue.items.append(std.testing.allocator, .{ .sock = 101, .peer_addr = peer, .accepted_at_ns = 0, .admission = &admission });
    try queue.items.append(std.testing.allocator, .{ .sock = 202, .peer_addr = peer, .accepted_at_ns = 1, .admission = &admission });
    try queue.items.append(std.testing.allocator, .{ .sock = 303, .peer_addr = peer, .accepted_at_ns = 2, .admission = &admission });

    var drained: std.ArrayList(stream_acceptor.AcceptedConnectionJob) = .empty;
    defer drained.deinit(std.testing.allocator);
    try drained.ensureTotalCapacity(std.testing.allocator, 3);
    try drained.append(std.testing.allocator, .{ .sock = 999, .peer_addr = peer, .accepted_at_ns = 99 });

    stream_acceptor.processIncomingAccepted(
        &ctx,
        &queue,
        &drained,
        initAcceptedConn,
        appendAcceptedConn,
        closeAcceptedConn,
    );

    try std.testing.expectEqual(@as(usize, 1), ctx.appended_count);
    try std.testing.expect(ctx.conns[0].appended);
    try std.testing.expect(!ctx.conns[1].appended);
    try std.testing.expect(ctx.conns[2].closed_immediately);
    try std.testing.expectEqual(@as(usize, 0), queue.items.items.len);
    try std.testing.expectEqual(1, admission.active.load(.acquire));
    try std.testing.expectEqual(&admission, ctx.conns[0].admission.?);
    closeAcceptedConn(&ctx.conns[0]);
    try std.testing.expectEqual(0, admission.active.load(.acquire));
}

test "runtime.stream_acceptor: drainAcceptedQueue closes drained sockets" {
    var queue = FakeQueue{};
    defer queue.deinit(std.testing.allocator);

    var wakeup1 = try compat_wakeup.WakeupSocket.init();
    defer wakeup1.deinit();
    var wakeup2 = try compat_wakeup.WakeupSocket.init();
    defer wakeup2.deinit();

    var admission: wizdns.runtime.capacity.Capacity = .{ .limit = 2 };
    try std.testing.expect(admission.tryAcquire());
    try std.testing.expect(admission.tryAcquire());
    const peer = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5301);
    const first = wakeup1.send_sock;
    const second = wakeup2.send_sock;
    try queue.items.append(std.testing.allocator, .{ .sock = first, .peer_addr = peer, .accepted_at_ns = 0, .admission = &admission });
    wakeup1.send_sock = compat_poll.INVALID_FD;
    defer stream_acceptor.drainAcceptedQueue(&queue);
    try queue.items.append(std.testing.allocator, .{ .sock = second, .peer_addr = peer, .accepted_at_ns = 1, .admission = &admission });
    wakeup2.send_sock = compat_poll.INVALID_FD;

    stream_acceptor.drainAcceptedQueue(&queue);

    try std.testing.expectEqual(@as(usize, 0), queue.items.items.len);
    try std.testing.expectEqual(@as(usize, 0), admission.active.load(.acquire));
    var send_failed_1 = false;
    _ = compat_net.send(first, "x", 0) catch {
        send_failed_1 = true;
    };
    var send_failed_2 = false;
    _ = compat_net.send(second, "y", 0) catch {
        send_failed_2 = true;
    };
    try std.testing.expect(send_failed_1);
    try std.testing.expect(send_failed_2);
}

test "runtime.stream_acceptor: acceptIntoPollers forwards accepted socket and exits on stop wakeup" {
    try compat_signal.init();
    defer compat_signal.deinit();

    const bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listen_fd = try stream_acceptor.createTcpServerSocket(bind_addr, 4);
    defer compat_socket.close(listen_fd);

    var local_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var local_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
    try compat_socket.getsockname(listen_fd, @ptrCast(&local_storage), &local_len);
    const local_addr = dns_resolve.Address{ .storage = local_storage, .len = local_len };

    var poller_storage = [_]FakeIncomingPoller{.{ .allocator = std.testing.allocator }};
    defer {
        for (poller_storage[0].accepted_jobs.items) |job| compat_socket.close(job.sock);
        poller_storage[0].deinit();
    }
    var poller_pool = FakePollerPool{ .allocator = std.testing.allocator, .pollers = poller_storage[0..] };
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    var runtime = try stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();

    const Worker = struct {
        fn run(server_sock: compat_socket.socket_t, runtime_: *stream_runtime.Runtime, pool: *FakePollerPool) void {
            _ = stream_acceptor.acceptIntoPollers(server_sock, runtime_, pool, "test.stream_acceptor", "tcp");
        }
    };
    const worker = try std.Thread.spawn(.{}, Worker.run, .{ listen_fd, &runtime, &poller_pool });
    var joined = false;
    defer if (!joined) {
        compat_signal.requestStop();
        worker.join();
    };

    const client_fd = try compat_socket.socket(local_addr.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    defer compat_socket.close(client_fd);
    try compat_socket.connect(client_fd, local_addr.sockaddrConst(), local_addr.getOsSockLen());

    try poller_storage[0].published.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });

    compat_signal.requestStop();
    worker.join();
    joined = true;

    try std.testing.expectEqual(@as(usize, 1), poller_storage[0].accepted_jobs.items.len);
    try std.testing.expect(poller_storage[0].accepted_jobs.items[0].peer_addr.getPort() != 0);
    try std.testing.expect(poller_storage[0].accepted_jobs.items[0].sock != listen_fd);
    try std.testing.expectEqual(@as(usize, 1), runtime.connections.active.load(.acquire));
    const job = &poller_storage[0].accepted_jobs.items[0];
    job.admission.?.release();
    job.admission = null;
    try std.testing.expectEqual(@as(usize, 0), runtime.connections.active.load(.acquire));
}

test "runtime.stream_acceptor: acceptIntoPollers closes socket when poller queue is full" {
    try compat_signal.init();
    defer compat_signal.deinit();

    const bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listen_fd = try stream_acceptor.createTcpServerSocket(bind_addr, 4);
    defer compat_socket.close(listen_fd);

    var local_storage: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
    var local_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
    try compat_socket.getsockname(listen_fd, @ptrCast(&local_storage), &local_len);
    const local_addr = dns_resolve.Address{ .storage = local_storage, .len = local_len };

    var poller_storage = [_]FakeIncomingPoller{.{
        .allocator = std.testing.allocator,
        .queue_full_once = true,
    }};
    defer poller_storage[0].deinit();
    var poller_pool = FakePollerPool{ .allocator = std.testing.allocator, .pollers = poller_storage[0..] };
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    var runtime = try stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();

    const Worker = struct {
        fn run(server_sock: compat_socket.socket_t, runtime_: *stream_runtime.Runtime, pool: *FakePollerPool) void {
            _ = stream_acceptor.acceptIntoPollers(server_sock, runtime_, pool, "test.stream_acceptor", "tcp");
        }
    };
    const worker = try std.Thread.spawn(.{}, Worker.run, .{ listen_fd, &runtime, &poller_pool });
    var joined = false;
    defer if (!joined) {
        compat_signal.requestStop();
        worker.join();
    };

    const client_fd = try compat_socket.socket(local_addr.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    defer compat_socket.close(client_fd);
    try compat_socket.connect(client_fd, local_addr.sockaddrConst(), local_addr.getOsSockLen());

    try poller_storage[0].published.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });

    compat_signal.requestStop();
    worker.join();
    joined = true;

    try std.testing.expectEqual(@as(usize, 0), poller_storage[0].accepted_jobs.items.len);
    const rejected_sock = poller_storage[0].queue_full_sock orelse return error.TestExpectedRejectedSocket;
    var send_failed = false;
    _ = compat_net.send(rejected_sock, "x", 0) catch {
        send_failed = true;
    };
    try std.testing.expect(send_failed);
    try std.testing.expectEqual(@as(usize, 0), runtime.connections.active.load(.acquire));
}

test "runtime.stream_acceptor: acceptIntoPollers exits on closed listen socket" {
    const bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listen_fd = try stream_acceptor.createTcpServerSocket(bind_addr, 4);
    compat_socket.close(listen_fd);

    var poller_storage = [_]FakeIncomingPoller{.{ .allocator = std.testing.allocator }};
    defer poller_storage[0].deinit();
    var poller_pool = FakePollerPool{ .allocator = std.testing.allocator, .pollers = poller_storage[0..] };
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    var runtime = try stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();

    const exit_reason = stream_acceptor.acceptIntoPollers(listen_fd, &runtime, &poller_pool, "test.stream_acceptor", "tcp");

    try std.testing.expectEqual(@as(usize, 0), poller_storage[0].accepted_jobs.items.len);
    try std.testing.expectEqual(stream_acceptor.ExitReason.failed, exit_reason);
}

test "runtime.stream_acceptor: shutdown drains multiple fixed batches under allocator exhaustion" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const Queue = wizdns.runtime.shared_queue.Queue(stream_acceptor.AcceptedConnectionJob);
    const count = wizdns.platform.compat.events.MAX_BATCH_EVENTS + 1;
    var storage = try Queue.Storage.init(failing.allocator(), count);
    defer storage.deinit();
    var admission = wizdns.runtime.capacity.Capacity{ .limit = count };
    var poller = struct {
        stopping: std.atomic.Value(bool) = .init(false),
        stop_closed_once: bool = false,
        incoming: Queue,
    }{ .incoming = Queue.init(&storage) };
    const queue = &poller.incoming;
    defer queue.deinit();
    defer stream_acceptor.drainAcceptedQueue(queue);
    var fds: [count]compat_socket.socket_t = undefined;
    for (&fds) |*fd| {
        fd.* = try compat_socket.socket(compat_socket.AF.INET, compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
        try std.testing.expect(admission.tryAcquire());
        try std.testing.expectEqual(.queued, queue.push(.{
            .sock = fd.*,
            .peer_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1),
            .accepted_at_ns = 0,
            .admission = &admission,
        }));
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try std.testing.expect(!stream_acceptor.beginShutdown(&poller));
    try std.testing.expectEqual(count, queue.len());
    poller.stopping.store(true, .seq_cst);
    try std.testing.expect(stream_acceptor.beginShutdown(&poller));
    try std.testing.expect(!stream_acceptor.beginShutdown(&poller));
    try std.testing.expectEqual(@as(usize, 0), queue.len());
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expectEqual(0, admission.active.load(.acquire));
    for (fds) |fd| {
        if (compat_socket.setNonBlocking(fd, true)) |_| return error.SocketStillOpen else |_| {}
    }
    try std.testing.expect(!failing.has_induced_failure);
}
