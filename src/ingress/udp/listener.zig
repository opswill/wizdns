// UDP socket ownership, round-robin dispatch and bounded response delivery.
const std = @import("std");
const query_mod = @import("../../query/mod.zig");
const metrics_registry = @import("../../observability/metrics_registry.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const BackendDiagnostics = @import("../../observability/event_backend.zig").Tracker;
const logger = @import("../../observability/logger.zig");
const datagram_runtime = @import("../../runtime/listener/datagram_runtime.zig");
const datagram_socket = @import("../../runtime/listener/datagram_socket.zig");
const listener_limits = @import("../../runtime/limits.zig");
const listener_utils = @import("../../runtime/listener/mod.zig");
const runtime_startup = @import("../../runtime/startup_latch.zig");
const runtime_threading = @import("../../runtime/threading.zig");
const dns_packet = @import("../../wire/dns/mod.zig");
const platform = @import("../../platform/mod.zig");
const compat_socket = platform.compat.socket;
const owner_loop = @import("../../runtime/owner_loop.zig");
const lifecycle = @import("../../runtime/listener/lifecycle.zig");
const stop_source = @import("../../runtime/stop_source.zig");
const dns_resolve = platform.compat.dns_resolve;
const queries = @import("query_owner.zig");
const Owner = queries.Loop;
const SCOPE = "listener.udp";
const MAX_UDP_PACKET_BYTES = queries.packet_capacity;
const UdpResponseQueue = @import("response_queue.zig").Queue;

const Context = struct {
    sock: compat_socket.socket_t,
    runtime: *datagram_runtime.Runtime,
    pool: *queries.Pool,
    workers: []queries.Owner,
    rr_index: usize = 0,
    received: [datagram_socket.RECEIVE_BUDGET]*queries.Packet = undefined,
    received_count: usize = 0,
    output: *queries.Packets,
    socket_owner: *Owner,
    stop: *stop_source.Source,
    send_queue: *UdpResponseQueue,
    drop_buf: []u8,
    notifications: *datagram_socket.ReceiveNotifications,
    owner_id: usize = 0,
    manage_shutdown_state: bool = true,

    fn sendAndReleasePackets(self: *Context, ready: []*queries.Packet) void {
        if (ready.len == 0) return;
        var batch: [platform.compat.net.max_mmsg_batch]UdpResponseQueue.Response = undefined;
        var count: usize = 0;
        for (ready) |packet| {
            const body = packet.response.slice();
            if (body.len == 0) continue;
            // Query processing is complete. Its receive buffer can hold a truncated reply.
            const response = udpPayload(packet.slice(), body, &packet.bytes, &packet.request_id) orelse continue;
            batch[count] = .{ .addr = &packet.client_addr, .len = packet.client_len, .id = &packet.request_id, .body = response };
            count += 1;
            if (count == batch.len) {
                self.send_queue.sendBatch(self.sock, &batch);
                count = 0;
            }
        }
        if (count != 0) self.send_queue.sendBatch(self.sock, batch[0..count]);
        for (ready) |packet| {
            packet.response.deinit();
            self.pool.releaseLocal(packet);
        }
    }

    fn consumeResponses(self: *Context) void {
        var packets: [64]*queries.Packet = undefined;
        if (self.workers.len == 1) {
            self.sendAndReleasePackets(self.workers[0].takeFinished(&packets));
            if (self.output.len() == 0) return;
        }
        const ready = packets[0..self.output.drainTo(&packets)];
        self.sendAndReleasePackets(ready);
    }

    fn workersDone(self: *Context) bool {
        for (self.workers) |*worker| if (!worker.done.load(.seq_cst)) return false;
        return true;
    }
};

const ReusePortShard = struct {
    sock: compat_socket.socket_t,
    adopted: bool = false,
    id: usize,
    pool: queries.Pool = undefined,
    pool_inited: bool = false,
    send_queue: UdpResponseQueue = undefined,
    send_queue_inited: bool = false,
    socket_owner: Owner = undefined,
    socket_owner_inited: bool = false,
    object: owner_loop.ObjectId = undefined,
    watch: owner_loop.WatchId = undefined,
    output: queries.Packets = undefined,
    output_inited: bool = false,
    worker: [1]queries.Owner = undefined,
    worker_inited: bool = false,
    notifications: datagram_socket.ReceiveNotifications = .{},
    subscription: stop_source.Subscription = .{},
    subscribed: bool = false,
    drop_buf: [MAX_UDP_PACKET_BYTES]u8 = undefined,
    thread: ?std.Thread = null,
    runtime: *datagram_runtime.Runtime = undefined,
    stop: *stop_source.Source = undefined,

    fn deinit(self: *ReusePortShard, allocator: std.mem.Allocator) void {
        if (self.subscribed) {
            self.stop.unsubscribe(&self.subscription);
            self.subscribed = false;
        }
        if (self.worker_inited) {
            self.worker[0].requestStop();
            self.worker[0].deinit();
            self.worker_inited = false;
        }
        if (self.output_inited) {
            self.output.deinit();
            self.output_inited = false;
        }
        if (self.socket_owner_inited) {
            self.socket_owner.deinit();
            self.socket_owner_inited = false;
        }
        if (!self.adopted) {
            compat_socket.close(self.sock);
            self.adopted = true;
        }
        if (self.send_queue_inited) {
            self.send_queue.deinit(allocator);
            self.send_queue_inited = false;
        }
        if (self.pool_inited) {
            self.pool.deinit();
            self.pool_inited = false;
        }
    }

    fn runThread(self: *ReusePortShard) void {
        var ctx = Context{
            .sock = self.sock,
            .runtime = self.runtime,
            .pool = &self.pool,
            .workers = self.worker[0..],
            .output = &self.output,
            .socket_owner = &self.socket_owner,
            .stop = self.stop,
            .send_queue = &self.send_queue,
            .drop_buf = &self.drop_buf,
            .notifications = &self.notifications,
            .owner_id = self.id,
            .manage_shutdown_state = false,
        };
        runOwner(&ctx, self.object, self.watch) catch |err| {
            logger.err(SCOPE, "UDP reuseport owner failed: owner={d} error={s}", .{ self.id, @errorName(err) });
            platform.compat.process.terminateFailure();
        };
    }
};

const MetricsRuntimeCtx = struct {
    runtime: *datagram_runtime.Runtime,
    packet_pool: ?*queries.Pool = null,
    send_queue: ?*UdpResponseQueue = null,
    output: ?*queries.Packets = null,
    workers: []queries.Owner = &.{},
    shards: []ReusePortShard = &.{},
    ingress_peak: std.atomic.Value(usize) = .init(0),
    result_peak: std.atomic.Value(usize) = .init(0),

    fn snapshot(raw: *anyopaque) metrics_lib.ListenerRuntimeSnapshot {
        const ctx: *MetricsRuntimeCtx = @ptrCast(@alignCast(raw));
        var ingress: @import("../../runtime/metrics.zig").QueueMetrics = .{};
        var result: @import("../../runtime/metrics.zig").QueueMetrics = .{};
        var allocated: usize = 0;

        if (ctx.shards.len != 0) {
            for (ctx.shards) |*shard| {
                const pending = shard.worker[0].incoming.queueStats();
                ingress.depth += pending.depth;
                ingress.max_len = @max(ingress.max_len, pending.max_len);
                ingress.dropped += pending.dropped + shard.pool.droppedCount();
                ingress.oldest_age_ms = @max(ingress.oldest_age_ms, pending.oldest_age_ms);

                const sq = shard.send_queue.snapshot();
                const out = shard.output.queueStats();
                result.depth += sq.depth + out.depth;
                result.max_len += sq.max_len + out.max_len;
                result.dropped += sq.dropped + out.dropped;
                allocated += shard.pool.allocatedCount();
            }
        } else {
            for (ctx.workers) |*worker| {
                const pending = worker.incoming.queueStats();
                ingress.depth += pending.depth;
                ingress.max_len = pending.max_len;
                ingress.dropped += pending.dropped;
                ingress.oldest_age_ms = @max(ingress.oldest_age_ms, pending.oldest_age_ms);
            }
            if (ctx.packet_pool) |pool| {
                ingress.dropped += pool.droppedCount();
                allocated = pool.allocatedCount();
            }
            if (ctx.send_queue) |sq| result = sq.snapshot();
            if (ctx.output) |out_q| {
                const output = out_q.queueStats();
                result.depth += output.depth;
                result.max_len += output.max_len;
                result.dropped += output.dropped;
            }
        }

        ingress.peak = @import("../../runtime/metrics.zig").observePeak(&ctx.ingress_peak, ingress.depth);
        result.peak = @import("../../runtime/metrics.zig").observePeak(&ctx.result_peak, result.depth);
        var snapshot_value = metrics_lib.fromRuntimeMetricsSnapshotWithQueues(ctx.runtime.runtime_metrics.snapshot(.{}), ingress, result);
        snapshot_value.packet_buffer_allocated = allocated;
        snapshot_value.packet_buffer_bytes = allocated * @sizeOf(queries.Packet);
        return snapshot_value;
    }
};

fn udpPayload(query: []const u8, body: []const u8, truncated: []u8, request_id: *const [8]u8) ?[]const u8 {
    var limit: usize = 512;
    if (body.len > limit) {
        if (dns_packet.edns.udpPayloadSizeFromPacket(query) catch null) |udp_size| {
            limit = @min(MAX_UDP_PACKET_BYTES, @max(limit, udp_size));
        }
    }

    return dns_packet.truncateResponseForUdp(body, limit, truncated) catch {
        logger.warnWithId(SCOPE, request_id, "无法截断 UDP 响应，丢弃响应: protocol=udp bytes={d} limit={d}", .{ body.len, limit });
        return null;
    };
}

fn sendUdpServfailOrDrop(
    allocator: std.mem.Allocator,
    send_queue: *UdpResponseQueue,
    sock: compat_socket.socket_t,
    client_addr: *const compat_socket.sockaddr_storage,
    client_len: compat_socket.socklen_t,
    query: []const u8,
    request_id: *const [8]u8,
    reason: []const u8,
) void {
    var servfail = listener_utils.query_result.buildServfailResponse(allocator, query) orelse {
        logger.warnWithId(SCOPE, request_id, "无法返回 SERVFAIL，丢弃请求: protocol=udp reason={s}", .{reason});
        return;
    };
    defer servfail.deinit();

    logger.debugWithId(SCOPE, request_id, "返回 SERVFAIL: protocol=udp reason={s}", .{reason});
    var truncated: [MAX_UDP_PACKET_BYTES]u8 = undefined;
    const response = udpPayload(query, servfail.bodySlice(), &truncated, request_id) orelse return;
    send_queue.sendOrQueue(sock, client_addr, client_len, request_id, response);
}

fn runReusePortShards(
    socks: []const compat_socket.socket_t,
    bound_addr: dns_resolve.Address,
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    context: *lifecycle.Context,
    core: listener_limits.ListenerRuntime,
    allocator: std.mem.Allocator,
) !void {
    const capacity = std.math.cast(u32, core.capacity) orelse return error.InvalidCapacity;
    const packet_count = core.capacity + platform.compat.net.max_mmsg_batch;
    const shard_queue_limit = @max(@as(usize, 1), std.math.divCeil(usize, core.capacity, socks.len) catch core.capacity);
    const shard_packet_count = shard_queue_limit + platform.compat.net.max_mmsg_batch;

    var runtime = datagram_runtime.Runtime.init(allocator, context.connections);
    runtime.configureAdmissionBudget(context.queries, 0);
    runtime.runtime_metrics.report_query_capacity = context.report_query_capacity;

    var output_storage = try queries.Packets.Storage.init(allocator, packet_count);
    defer output_storage.deinit();
    var incoming_storage = try queries.Packets.Storage.init(allocator, 1);
    defer incoming_storage.deinit();
    var completions_storage = try queries.Completions.Storage.init(allocator, capacity);
    defer completions_storage.deinit();

    const shards = try allocator.alloc(ReusePortShard, socks.len);
    defer allocator.free(shards);
    for (shards, socks, 0..) |*shard, sock, i| {
        shard.* = .{
            .sock = sock,
            .id = i,
            .runtime = &runtime,
            .stop = context.stop_source,
        };
    }
    defer {
        for (shards[1..]) |*shard| {
            if (shard.thread) |thread| {
                thread.join();
                shard.thread = null;
            }
        }
        for (shards) |*shard| shard.deinit(allocator);
    }

    for (shards, 0..) |*shard, i| {
        shard.pool = try queries.Pool.init(allocator, shard_packet_count);
        shard.pool_inited = true;
        shard.send_queue = try UdpResponseQueue.init(allocator, shard_queue_limit);
        shard.send_queue_inited = true;
        shard.socket_owner = try Owner.init(allocator, 1, 1);
        shard.socket_owner_inited = true;
        shard.socket_owner.attachWaitMetrics(&runtime.runtime_metrics.wait);
        shard.output = queries.Packets.init(&output_storage);
        shard.output_inited = true;
        try shard.worker[0].init(
            &runtime,
            dispatcher,
            listener_name,
            i,
            &incoming_storage,
            &completions_storage,
            &shard.output,
            &shard.socket_owner,
            &shard.notifications,
            false,
        );
        shard.worker_inited = true;
        shard.object = try shard.socket_owner.createObject();
        shard.watch = shard.socket_owner.adoptSocket(shard.object, shard.sock) catch |err| {
            try shard.socket_owner.releaseObject(shard.object);
            return err;
        };
        shard.adopted = true;
        shard.socket_owner.setInterest(shard.watch, .{ .read = true, .terminal = false }) catch |err| {
            retireSocket(&shard.socket_owner, shard.object, shard.watch) catch platform.compat.process.terminateFailure();
            return err;
        };
        context.stop_source.subscribe(&shard.subscription, &shard.socket_owner, wakeOwner);
        shard.subscribed = true;
    }

    var metrics_ctx = MetricsRuntimeCtx{ .runtime = &runtime, .shards = shards };
    const collector = metrics_registry.metricsCollector();
    if (collector) |c| c.attachListenerRuntime(listener_name, &metrics_ctx, MetricsRuntimeCtx.snapshot);
    defer if (collector) |c| c.detachListenerRuntime(listener_name, &metrics_ctx);

    {
        errdefer context.stop_source.stop();
        for (shards[1..]) |*shard| {
            shard.thread = try runtime_threading.spawn(ReusePortShard.runThread, .{shard});
        }
    }

    logger.info(SCOPE, "UDP 拓扑: mode=reuseport query_owners={d} socket_owners={d} threads={d}", .{ shards.len, shards.len, shards.len });
    runtime_startup.notifyReady(SCOPE, context.startup_latch, "UDP", bound_addr, listener_name);

    var ctx0 = Context{
        .sock = shards[0].sock,
        .runtime = &runtime,
        .pool = &shards[0].pool,
        .workers = shards[0].worker[0..],
        .output = &shards[0].output,
        .socket_owner = &shards[0].socket_owner,
        .stop = context.stop_source,
        .send_queue = &shards[0].send_queue,
        .drop_buf = &shards[0].drop_buf,
        .notifications = &shards[0].notifications,
        .owner_id = 0,
        .manage_shutdown_state = true,
    };
    runOwner(&ctx0, shards[0].object, shards[0].watch) catch |err| {
        logger.err(SCOPE, "UDP reuseport owner failed: owner=0 error={s}", .{@errorName(err)});
        platform.compat.process.terminateFailure();
    };
    for (shards[1..]) |*shard| {
        if (shard.thread) |thread| {
            thread.join();
            shard.thread = null;
        }
    }
}

pub fn run(bind_addr: dns_resolve.Address, dispatcher: *query_mod.Dispatcher, listener_name: []const u8, context: *lifecycle.Context, core: listener_limits.ListenerRuntime, allocator: std.mem.Allocator) !void {
    const sock = try compat_socket.socketNonBlockingCloseOnExec(bind_addr.family(), compat_socket.SOCK.DGRAM, 0);
    var adopted = false;
    defer if (!adopted) compat_socket.close(sock);
    const reuseport_enabled = try datagram_socket.configureBoundDatagramSocketWithReusePort(sock, bind_addr, SCOPE, "UDP");
    const bound_addr = try dns_resolve.Address.fromSocket(sock);

    if (core.workers > 1 and reuseport_enabled and compat_socket.supportsUdpReusePortLoadBalance()) {
        const socks = try allocator.alloc(compat_socket.socket_t, core.workers);
        defer allocator.free(socks);
        socks[0] = sock;
        var opened: usize = 1;
        var all_ok = true;
        while (opened < core.workers) : (opened += 1) {
            const extra = compat_socket.socketNonBlockingCloseOnExec(bound_addr.family(), compat_socket.SOCK.DGRAM, 0) catch {
                all_ok = false;
                break;
            };
            const extra_reuseport = datagram_socket.configureBoundDatagramSocketWithReusePort(extra, bound_addr, SCOPE, "UDP") catch {
                compat_socket.close(extra);
                all_ok = false;
                break;
            };
            if (!extra_reuseport) {
                compat_socket.close(extra);
                all_ok = false;
                break;
            }
            socks[opened] = extra;
        }
        if (all_ok) {
            adopted = true;
            return runReusePortShards(socks, bound_addr, dispatcher, listener_name, context, core, allocator);
        }
        for (socks[1..opened]) |extra| compat_socket.close(extra);
    }

    const capacity = std.math.cast(u32, core.capacity) orelse return error.InvalidCapacity;
    const packet_count = core.capacity + platform.compat.net.max_mmsg_batch;
    var pool = try queries.Pool.init(allocator, packet_count);
    defer pool.deinit();
    var send_queue = try UdpResponseQueue.init(allocator, core.capacity);
    defer send_queue.deinit(allocator);
    var runtime = datagram_runtime.Runtime.init(allocator, context.connections);
    runtime.configureAdmissionBudget(context.queries, 0);
    runtime.runtime_metrics.report_query_capacity = context.report_query_capacity;
    var socket_owner = try Owner.init(allocator, 1, 1);
    defer socket_owner.deinit();
    socket_owner.attachWaitMetrics(&runtime.runtime_metrics.wait);
    var output_storage = try queries.Packets.Storage.init(allocator, packet_count);
    defer output_storage.deinit();
    var output = queries.Packets.init(&output_storage);
    defer output.deinit();
    var incoming = try queries.Packets.Storage.init(allocator, capacity);
    defer incoming.deinit();
    var completions = try queries.Completions.Storage.init(allocator, capacity);
    defer completions.deinit();
    const workers = try allocator.alloc(queries.Owner, core.workers);
    defer allocator.free(workers);
    var notifications: datagram_socket.ReceiveNotifications = .{};
    var initialized: usize = 0;
    defer {
        for (workers[0..initialized]) |*worker| worker.requestStop();
        for (workers[0..initialized]) |*worker| worker.deinit();
    }
    for (workers, 0..) |*worker, index| {
        try worker.init(&runtime, dispatcher, listener_name, index, &incoming, &completions, &output, &socket_owner, &notifications, workers.len > 1);
        initialized += 1;
        try worker.start();
    }
    var metrics_ctx = MetricsRuntimeCtx{ .runtime = &runtime, .packet_pool = &pool, .send_queue = &send_queue, .output = &output, .workers = workers };
    const collector = metrics_registry.metricsCollector();
    if (collector) |c| c.attachListenerRuntime(listener_name, &metrics_ctx, MetricsRuntimeCtx.snapshot);
    defer if (collector) |c| c.detachListenerRuntime(listener_name, &metrics_ctx);
    const object = try socket_owner.createObject();
    const watch = socket_owner.adoptSocket(object, sock) catch |err| {
        try socket_owner.releaseObject(object);
        return err;
    };
    adopted = true;
    socket_owner.setInterest(watch, .{ .read = true, .terminal = false }) catch |err| {
        retireSocket(&socket_owner, object, watch) catch platform.compat.process.terminateFailure();
        return err;
    };
    var subscription: stop_source.Subscription = .{};
    context.stop_source.subscribe(&subscription, &socket_owner, wakeOwner);
    defer context.stop_source.unsubscribe(&subscription);
    var drop_buf: [MAX_UDP_PACKET_BYTES]u8 = undefined;
    var ctx = Context{ .sock = sock, .runtime = &runtime, .pool = &pool, .workers = workers, .output = &output, .socket_owner = &socket_owner, .stop = context.stop_source, .send_queue = &send_queue, .drop_buf = &drop_buf, .notifications = &notifications };
    logger.info(SCOPE, "UDP 拓扑: query_owners={d} socket_owners=1 threads={d}", .{ workers.len, if (workers.len == 1) @as(usize, 1) else workers.len + 1 });
    runtime_startup.notifyReady(SCOPE, context.startup_latch, "UDP", bound_addr, listener_name);
    runOwner(&ctx, object, watch) catch |err| {
        logger.err(SCOPE, "UDP owner failed: error={s}", .{@errorName(err)});
        platform.compat.process.terminateFailure();
    };
}

fn drainSocket(ctx: *Context) bool {
    defer ctx.notifications.flush();
    const pending = datagram_socket.drainReadableSocketWithPool("bytes", ctx.sock, ctx.pool, ctx.drop_buf, ctx, struct {
        fn receive(self: *Context, packet_in: ?*queries.Packet, addr: compat_socket.sockaddr_storage, addr_len: compat_socket.socklen_t, len: usize) void {
            const packet = packet_in orelse return;
            if (self.stop.isStopped() or platform.compat.signal.shouldStop() or len < dns_packet.framing.HEADER_BYTES) {
                self.pool.releaseLocal(packet);
                return;
            }
            packet.len = len;
            packet.client_addr = addr;
            packet.client_len = addr_len;
            logger.generateRequestId(&packet.request_id);
            self.runtime.tryAdmitInflightQuery() catch {
                sendUdpServfailOrDrop(self.runtime.allocator, self.send_queue, self.sock, &addr, addr_len, packet.slice(), &packet.request_id, "listener_admission_limited");
                self.pool.releaseLocal(packet);
                return;
            };
            self.runtime.runtime_metrics.noteActiveInc();
            self.received[self.received_count] = packet;
            self.received_count += 1;
        }
    }.receive);
    if (ctx.workers.len == 1) {
        if (ctx.received_count != 0) {
            ctx.workers[0].processReceivedBatch(ctx.received[0..ctx.received_count]);
            ctx.received_count = 0;
        }
        return pending;
    }
    // Group only this turn's admitted packets, preserving round-robin across turns.
    var batch: [datagram_socket.RECEIVE_BUDGET]*queries.Packet = undefined;
    for (0..@min(ctx.received_count, ctx.workers.len)) |offset| {
        const worker = &ctx.workers[(ctx.rr_index + offset) % ctx.workers.len];
        var count: usize = 0;
        var i = offset;
        while (i < ctx.received_count) : (i += ctx.workers.len) {
            batch[count] = ctx.received[i];
            count += 1;
        }
        // Each queued or staged packet already holds one shared admission slot.
        const notify = worker.incoming.pushBatch(batch[0..count]) catch platform.compat.process.terminateFailure();
        if (notify) worker.incoming_notification.wake() catch platform.compat.process.terminateFailure();
    }
    ctx.rr_index = (ctx.rr_index + ctx.received_count) % ctx.workers.len;
    ctx.received_count = 0;
    return pending;
}

fn wakeOwner(raw: *anyopaque) void {
    const owner: *Owner = @ptrCast(@alignCast(raw));
    owner.wake() catch platform.compat.process.terminateFailure();
}

fn retireSocket(owner: *Owner, object: owner_loop.ObjectId, watch: owner_loop.WatchId) !void {
    try owner.closeSocket(watch);
    while (true) {
        _ = try owner.wait(-1);
        while (owner.nextReady()) |_| {
            while (try owner.nextWatchEvent(object)) |event| {
                if (event.result == .closed) {
                    try owner.releaseObject(object);
                    return;
                }
            }
        }
    }
}

fn runOwner(ctx: *Context, object: owner_loop.ObjectId, watch: owner_loop.WatchId) !void {
    const owner = ctx.socket_owner;
    var diagnostics: BackendDiagnostics = .{};
    _ = diagnostics.report(SCOPE, "UDP", ctx.owner_id, owner.backend.info());
    defer _ = diagnostics.report(SCOPE, "UDP", ctx.owner_id, owner.backend.info());
    var stopping = false;
    var read_pending = false;
    while (true) {
        if ((ctx.stop.isStopped() or platform.compat.signal.shouldStop()) and !stopping) {
            stopping = true;
            if (ctx.manage_shutdown_state) _ = ctx.runtime.shutdown_state.requestStop();
            for (ctx.workers) |*worker| worker.requestStop();
            if (ctx.manage_shutdown_state) _ = ctx.runtime.shutdown_state.beginDraining();
            read_pending = false;
        }
        while (owner.nextReady()) |ready| {
            if (ready.reasons.work and !stopping) read_pending = true;
            while (try owner.nextWatchEvent(object)) |event| switch (event.result) {
                .detached, .closed => unreachable,
                .ready => |flags| {
                    if (flags.failed) {
                        _ = compat_socket.clearSocketError(ctx.sock);
                        if (!stopping) read_pending = true;
                    }
                    read_pending = read_pending or (!stopping and flags.read);
                },
            };
        }
        if (read_pending and !stopping) read_pending = drainSocket(ctx);
        if (ctx.workers.len == 1) ctx.workers[0].process();
        ctx.consumeResponses();
        const write_pending = if (ctx.send_queue.hasPending()) ctx.send_queue.flush(ctx.sock) else false;
        if (stopping and ctx.workersDone() and ctx.output.len() == 0 and !ctx.send_queue.hasPending()) break;
        try owner.setInterest(watch, .{ .read = !stopping, .write = ctx.send_queue.hasPending(), .terminal = false });
        if ((ctx.stop.isStopped() or platform.compat.signal.shouldStop()) and !stopping) continue;
        const inline_work = ctx.workers.len == 1 and (ctx.workers[0].incoming.len() != 0 or ctx.workers[0].completions.hasPending() or ctx.workers[0].finished_count != 0);
        const pending = ctx.output.len() != 0 or read_pending or write_pending or inline_work;
        _ = diagnostics.report(SCOPE, "UDP", ctx.owner_id, owner.backend.info());
        if (try owner.wait(if (pending) 0 else -1)) ctx.runtime.runtime_metrics.noteWakeup();
    }
    try retireSocket(owner, object, watch);
    if (ctx.manage_shutdown_state) _ = ctx.runtime.shutdown_state.finish();
}
