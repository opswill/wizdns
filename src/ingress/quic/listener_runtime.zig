// One QUIC socket owner routes packets to W connection owners and drains bounded send snapshots.

const std = @import("std");
const config = @import("../../config/mod.zig");
const metrics_registry = @import("../../observability/metrics_registry.zig");
const query_mod = @import("../../query/mod.zig");
const logger = @import("../../observability/logger.zig");
const datagram_runtime = @import("../../runtime/listener/datagram_runtime.zig");
const datagram_socket = @import("../../runtime/listener/datagram_socket.zig");
const runtime_startup = @import("../../runtime/startup_latch.zig");
const runtime_limits = @import("../../runtime/limits.zig");
const platform = @import("../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const DatagramOwner = @import("../../runtime/listener/datagram_owner.zig").Owner;
const owner_mailbox = @import("../../runtime/owner_mailbox.zig");
const stop_source = @import("../../runtime/stop_source.zig");
const dns_resolve = platform.compat.dns_resolve;
const boringssl = platform.bindings.ssl;

pub const RunArgs = struct {
    addr: dns_resolve.Address,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    startup_latch: *runtime_startup.StartupLatch,
    stop: *stop_source.Source,
    tls_config: config.types.ListenerTLSConfig,
    runtime_budget: runtime_limits.ListenerRuntime,
    queries: *@import("../../runtime/capacity.zig").Capacity,
    connections: *@import("../../runtime/capacity.zig").Capacity,
    report_query_capacity: bool,
    allocator: std.mem.Allocator,
};

const owners = @import("connection_owner.zig");
const tls = @import("tls.zig");
const SendQueue = @import("send_queue.zig").Queue;
const packet_router = @import("packet_router.zig");

fn initMailboxes(queues: anytype, storage: anytype, waker: *owners.Loop) !void {
    var prepared: usize = 0;
    errdefer deinitMailboxes(queues[0..prepared], waker);
    for (queues) |*queue| {
        queue.* = try @TypeOf(queue.*).initShared(storage, try owner_mailbox.nextIncarnation());
        prepared += 1;
    }
}

fn deinitMailboxes(queues: anytype, waker: *owners.Loop) void {
    for (queues) |*queue| {
        if (!queue.state().stopping) queue.requestStop(waker) catch platform.compat.process.terminateFailure();
        queue.deinit();
    }
}

pub fn run(comptime Params: type, args: RunArgs) !void {
    const sock = try compat_socket.socketNonBlockingCloseOnExec(args.addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    var owns_sock = true;
    defer if (owns_sock) compat_socket.close(sock);
    try datagram_socket.configureBoundDatagramSocket(sock, args.addr, Params.scope, Params.display_protocol);
    const local_bind = try dns_resolve.Address.fromSocket(sock);
    const ssl_ctx = try tls.makeServerSslCtx(args.allocator, args.tls_config, Params.matchesAlpn);
    defer boringssl.SSL_CTX_free(ssl_ctx);
    var runtime = datagram_runtime.Runtime.init(args.allocator, args.connections);
    const storage_capacity = try std.math.mul(usize, args.runtime_budget.capacity, 2);
    var native_memory: @import("../../runtime/native_memory.zig").Memory = undefined;
    native_memory.init(args.allocator, try @import("../../transport/quic/runtime.zig").nativeMemoryBytes(storage_capacity));
    defer native_memory.deinit();
    const packet_capacity = try std.math.add(usize, args.connections.limit, platform.compat.net.max_mmsg_batch);
    runtime.configureAdmissionBudget(args.queries, storage_capacity);
    runtime.runtime_metrics.report_query_capacity = args.report_query_capacity;
    var socket_owner = try DatagramOwner.init(args.allocator, args.stop, &runtime.runtime_metrics.wait);
    defer socket_owner.deinit();
    try socket_owner.adopt(sock);
    owns_sock = false;
    var subscription: stop_source.Subscription = .{};
    args.stop.subscribe(&subscription, &socket_owner, DatagramOwner.notify);
    defer args.stop.unsubscribe(&subscription);
    const count = args.runtime_budget.workers;
    const routes = try Params.Routes.create(args.allocator, args.connections, count);
    defer routes.destroy();
    var pool = try owners.Pool.init(args.allocator, packet_capacity);
    defer pool.deinit();
    var incoming = try owners.Packets.Storage.init(args.allocator, std.math.cast(u32, packet_capacity) orelse return error.InvalidCapacity);
    defer incoming.deinit();
    var completions = try Params.ResultQueue.Storage.init(args.allocator, std.math.cast(u32, storage_capacity) orelse return error.InvalidCapacity);
    defer completions.deinit();
    var streams = try @import("../../runtime/listener/quic_streams.zig").Storage(Params.StreamState).init(args.allocator, storage_capacity);
    defer streams.deinit();
    const output = try SendQueue.create(args.allocator, storage_capacity, count);
    defer output.destroy();
    output.waker = &socket_owner.loop;
    const results = try args.allocator.alloc(Params.ResultQueue, count);
    defer args.allocator.free(results);
    try initMailboxes(results, &completions, &socket_owner.loop);
    defer deinitMailboxes(results, &socket_owner.loop);

    const inputs = try args.allocator.alloc(owners.Packets, count);
    defer args.allocator.free(inputs);
    try initMailboxes(inputs, &incoming, &socket_owner.loop);
    defer deinitMailboxes(inputs, &socket_owner.loop);

    const Worker = owners.Owner(Params);
    var notifications: datagram_socket.ReceiveNotifications = .{};
    const workers = try args.allocator.alloc(Worker, count);
    defer args.allocator.free(workers);
    var prepared: usize = 0;
    defer {
        for (workers[0..prepared]) |*worker| worker.requestStop();
        for (workers[0..prepared]) |*worker| {
            if (worker.thread == null and !worker.done.load(.seq_cst)) worker.process();
            worker.deinit();
        }
    }
    var retry_secret: [32]u8 = undefined;
    platform.compat.random.bytes(&retry_secret);
    for (workers, 0..) |*worker, id| {
        try worker.prepare(args.allocator, &inputs[id], &pool, &runtime, &routes.owners[id], &socket_owner.loop, &notifications, count > 1);
        worker.result_ctx = .{ .quic_memory = &native_memory, .stream_storage = &streams, .runtime = &runtime, .results = &results[id], .wakeup = worker.notify };
        worker.ctx = .{ .retry_secret = retry_secret, .runtime = &runtime, .local_addr = local_bind, .ssl_ctx = ssl_ctx, .dispatcher = args.dispatcher, .listener_name = args.listener_name, .allocator = args.allocator, .retirements = &worker.retirements, .dirty_conns = &worker.dirty, .result_ctx = &worker.result_ctx, .results = &results[id], .stats = &worker.stats, .sender = &output.endpoints[id] };
        output.endpoints[id].waker = worker.notify;
        prepared += 1;
    }
    for (workers) |*worker| try worker.start();
    var metrics_ctx: Params.MetricsRuntimeCtx = .{ .native_memory = &native_memory, .stream_storage = &streams, .runtime = &runtime, .results = results, .incoming = inputs, .input_pool = &pool, .output = output };
    const collector = metrics_registry.metricsCollector();
    if (collector) |c| c.attachListenerRuntime(args.listener_name, &metrics_ctx, Params.MetricsRuntimeCtx.snapshot);
    defer if (collector) |c| c.detachListenerRuntime(args.listener_name, &metrics_ctx);
    logger.info(Params.scope, "QUIC topology: connection_owners={d} socket_owners=1 threads={d}", .{ count, if (count == 1) @as(usize, 1) else count + 1 });
    runtime_startup.notifyReady(Params.scope, args.startup_latch, Params.display_protocol, local_bind, args.listener_name);
    const Front = struct {
        workers: []Worker,
        routes: *Params.Routes,
        pool: *owners.Pool,
        runtime: *datagram_runtime.Runtime,
        sock: compat_socket.socket_t,
        secret: *const [32]u8,
        rr: usize = 0,
        fn receive(self: *@This(), packet_in: ?*owners.Packet, remote: compat_socket.sockaddr_storage, remote_len: compat_socket.socklen_t, len: usize) void {
            const packet = packet_in orelse return;
            const reservation = packet_router.route(self.routes, self.secret, &self.rr, self.sock, &remote, remote_len, packet.bytes[0..len]) catch {
                self.runtime.runtime_metrics.noteAdmissionRejectedConnection();
                self.pool.releaseLocal(packet);
                return;
            } orelse {
                self.pool.releaseLocal(packet);
                return;
            };
            packet.route = reservation.lease;
            packet.remote = remote;
            packet.remote_len = remote_len;
            packet.len = len;
            const worker = &self.workers[packet.route.owner];
            _ = worker.incoming.submit(packet, &worker.incoming_notification) catch {
                if (reservation.created) self.routes.release(reservation.lease) catch platform.compat.process.terminateFailure();
                self.pool.releaseLocal(packet);
                return;
            };
        }
        fn allDone(self: *@This()) bool {
            for (self.workers) |*worker| if (!worker.done.load(.seq_cst)) return false;
            return true;
        }
    };
    var front: Front = .{ .workers = workers, .routes = routes, .pool = &pool, .runtime = &runtime, .sock = sock, .secret = &retry_secret };
    var drop_buf: [std.math.maxInt(u16)]u8 = undefined;
    var stopping = false;
    var read_pending = false;
    while (true) {
        if (socket_owner.isStopped() and !stopping) {
            stopping = true;
            routes.requestStop();
            _ = runtime.shutdown_state.requestStop();
            _ = runtime.shutdown_state.beginDraining();
            for (workers) |*worker| worker.requestStop();
            read_pending = false;
        }
        if (read_pending and !stopping) {
            defer notifications.flush();
            read_pending = datagram_socket.drainReadableSocketWithPool("bytes", sock, &pool, &drop_buf, &front, Front.receive);
        }
        if (count == 1) workers[0].process();
        const more_output = output.flush(sock);
        if (stopping and front.allDone() and !output.hasPending()) break;
        if (!stopping and socket_owner.isStopped()) continue;
        const timeout: i32 = if (read_pending or more_output) 0 else if (count == 1 and !workers[0].done.load(.seq_cst)) workers[0].timeout() else -1;
        const outcome = socket_owner.wait(!stopping, output.hasPending(), timeout) catch platform.compat.process.terminateFailure();
        if (outcome.wakeup_readable) runtime.runtime_metrics.noteWakeup();
        read_pending = read_pending or (!stopping and outcome.socket_readable);
    }
    output.requestStop();
    _ = runtime.shutdown_state.finish();
}
