// QUIC connection owners consume routed packets, query completions and send outcomes on one thread.
const std = @import("std");
const platform = @import("../../platform/mod.zig");
const mailbox = @import("../../runtime/owner_mailbox.zig");
const ResultQueue = @import("result_mailbox.zig").Mailbox;
const Runtime = @import("../../runtime/listener/datagram_runtime.zig").Runtime;
const loop = @import("../../runtime/listener/datagram_loop.zig");
const expiry = @import("../../runtime/listener/datagram_expiry.zig");
const logger = @import("../../observability/logger.zig");
const ReceiveNotifications = @import("../../runtime/listener/datagram_socket.zig").ReceiveNotifications;
pub const Loop = @import("../../runtime/owner_loop.zig").OwnerLoop(platform.compat.events.Backend, void);
pub const Packet = struct {
    next: ?*Packet = null,
    route: @import("connection_routes.zig").Lease = undefined,
    remote: platform.compat.socket.sockaddr_storage = undefined,
    remote_len: platform.compat.socket.socklen_t = 0,
    len: usize = 0,
    bytes: [std.math.maxInt(u16)]u8 = undefined,
};
pub const Packets = mailbox.Mailbox(*Packet, noreturn, noreturn, void);
pub const Pool = @import("../../runtime/listener/datagram_pool.zig").SingleConsumerFreeListPool(Packet, "next");

pub const ListenerStats = struct {
    accepted: u64 = 0,
    live_peak: usize = 0,
    requests_total: u64 = 0,
};

pub fn ResultContext(comptime State: type) type {
    return struct {
        quic_memory: *@import("../../runtime/native_memory.zig").Memory,
        stream_storage: *@import("../../runtime/listener/quic_streams.zig").Storage(State),
        runtime: *Runtime,
        results: *ResultQueue,
        wakeup: *Loop,
    };
}

pub fn LoopContext(comptime Connection: type, comptime State: type) type {
    return struct {
        sender: *@import("send_queue.zig").Queue.Endpoint,
        retry_secret: [32]u8,
        runtime: *Runtime,
        local_addr: platform.compat.dns_resolve.Address,
        ssl_ctx: *platform.bindings.ssl.SSL_CTX,
        dispatcher: *@import("../../query/mod.zig").Dispatcher,
        listener_name: []const u8,
        allocator: std.mem.Allocator,
        retirements: *@import("../../runtime/listener/datagram_retirement.zig").Queue(Connection),
        dirty_conns: *@import("../../runtime/intrusive_list.zig").List(Connection, "dirty_link"),
        result_ctx: *ResultContext(State),
        results: *ResultQueue,
        stats: *ListenerStats,
    };
}

pub fn Owner(comptime Params: type) type {
    return struct {
        const Self = @This();
        const Connection = Params.Connection;
        ctx: Params.LoopCtx,
        result_ctx: Params.ResultCtx,
        runtime: *Runtime,
        connections: *Params.Routes.Owner,
        socket_owner: *Loop,
        incoming: *Packets,
        pool: *Pool,
        waker: ?Loop = null,
        notify: *Loop,
        incoming_notification: ReceiveNotifications.Target,
        thread: ?std.Thread = null,
        stopping: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        canceled: bool = false,
        drained: [platform.compat.events.MAX_BATCH_EVENTS]Params.MailboxEvent = undefined,
        dirty: @import("../../runtime/intrusive_list.zig").List(Connection, "dirty_link") = .{},
        retirements: @import("../../runtime/listener/datagram_retirement.zig").Queue(Connection) = .{},
        deadlines: expiry.Queue(Connection) = .{},
        writes: @import("../../runtime/listener/datagram_writes.zig").Queue(Connection) = .{},
        stats: Params.ListenerStats = .{},
        active: usize = 0,

        pub fn prepare(self: *Self, allocator: std.mem.Allocator, incoming: *Packets, pool: *Pool, runtime: *Runtime, connections: *Params.Routes.Owner, socket_owner: *Loop, notifications: *ReceiveNotifications, threaded: bool) !void {
            self.* = .{ .ctx = undefined, .result_ctx = undefined, .runtime = runtime, .connections = connections, .socket_owner = socket_owner, .incoming = incoming, .pool = pool, .notify = socket_owner, .incoming_notification = undefined };
            if (threaded) {
                self.waker = try Loop.init(allocator, 1, 1);
                self.notify = &self.waker.?;
                self.notify.attachWaitMetrics(&runtime.runtime_metrics.wait);
            }
            self.incoming_notification = .{ .queue = notifications, .waker = self.notify };
        }

        pub fn start(self: *Self) !void {
            if (self.waker != null) self.thread = try @import("../../runtime/threading.zig").spawn(run, .{self});
        }

        pub fn requestStop(self: *Self) void {
            self.stopping.store(true, .seq_cst);
            self.incoming.requestStop(self.notify) catch platform.compat.process.terminateFailure();
        }

        pub fn deinit(self: *Self) void {
            std.debug.assert(!self.incoming_notification.queued);
            if (self.thread) |thread| thread.join();
            std.debug.assert(self.done.load(.seq_cst));
            if (self.waker) |*waker| waker.deinit();
        }

        fn run(self: *Self) void {
            var diagnostics: @import("../../observability/event_backend.zig").Tracker = .{};
            _ = diagnostics.report(Params.scope, "QUIC-connection", self.connections.id, self.notify.backend.info());
            defer _ = diagnostics.report(Params.scope, "QUIC-connection", self.connections.id, self.notify.backend.info());
            while (!self.done.load(.seq_cst)) {
                self.process();
                if (self.done.load(.seq_cst)) break;
                if (self.notify.wait(self.timeout()) catch platform.compat.process.terminateFailure()) self.runtime.runtime_metrics.noteWakeup();
                _ = diagnostics.report(Params.scope, "QUIC-connection", self.connections.id, self.notify.backend.info());
                while (self.notify.nextReady()) |_| unreachable;
            }
        }

        pub fn timeout(self: *Self) i32 {
            if (self.incoming.hasPending() or self.ctx.results.hasPending() or self.dirty.len != 0 or self.ctx.sender.hasFailures()) return 0;
            return expiry.timeoutMsFromExpiry(platform.bindings.quic.timestamp(), self.deadlines.nextExpiry());
        }

        pub fn process(self: *Self) void {
            if (self.done.load(.seq_cst)) return;
            if (self.stopping.load(.seq_cst) and !self.canceled) {
                self.canceled = true;
                self.ctx.sender.requestStop();
                var it = self.connections.iterator();
                while (it.next()) |conn| {
                    conn.pending_packet = .{};
                    @import("connection_loop.zig").markClosed(conn, .stopping);
                }
                self.deadlines.clear();
                self.writes.clear();
            }
            var incoming: [platform.compat.events.MAX_BATCH_EVENTS]Packets.Message = undefined;
            for (incoming[0..self.incoming.drainTo(&incoming)]) |message| {
                const packet = message.payload.submit;
                self.incoming.release(message.ticket) catch platform.compat.process.terminateFailure();
                if (!self.canceled) Params.processInboundPacket(&self.ctx, self.connections, packet.route, &self.active, packet.remote, packet.remote_len, packet.bytes[0..packet.len]);
                self.pool.release(packet);
            }
            var remaining: usize = platform.compat.events.MAX_BATCH_EVENTS;
            while (remaining != 0) : (remaining -= 1) {
                const packet = self.ctx.sender.takeFailure() orelse break;
                if (self.connections.resolve(packet.route)) |resolved| switch (resolved) {
                    .live => |conn| {
                        logger.warn(Params.scope, "QUIC send failed: owner={d} error={s}", .{ self.connections.id, @errorName(packet.failure) });
                        conn.pending_packet = .{};
                        @import("connection_loop.zig").markClosed(conn, .write_error);
                    },
                    .pending, .retiring => {},
                };
                self.ctx.sender.release(packet);
            }
            const completed = self.drained[0..self.ctx.results.drainTo(&self.drained)];
            Params.processResults(completed);
            for (completed) |message| self.ctx.results.release(message.ticket) catch platform.compat.process.terminateFailure();
            if (!self.canceled) {
                self.deadlines.markExpired(platform.bindings.quic.timestamp());
                self.writes.notifyWritable();
                loop.flushDirtyBatch(&self.dirty, self, flush);
            }
            const Cleanup = struct {
                fn unschedule(owner: *Self, conn: *Connection) void {
                    owner.deadlines.remove(conn);
                    owner.writes.remove(conn);
                }
            };
            // Retained jobs and each connection's dirty references must finish before destruction.
            if (self.canceled) while (self.dirty.pop()) |conn| {
                conn.dirty_queued = false;
            };
            self.active -= self.retirements.cleanup(self, Cleanup.unschedule, Params.deinitConnection);
            if (self.canceled and self.active == 0 and !self.incoming.hasPending() and !self.ctx.results.hasPending() and !self.ctx.sender.hasOutstanding()) {
                self.ctx.results.requestStop(self.notify) catch platform.compat.process.terminateFailure();
                _ = self.ctx.results.publishers.close();
                self.ctx.results.publishers.waitDrained();
                self.connections.clearPending();
                self.deadlines.clear();
                self.writes.clear();
                self.retirements.clear();
                logger.info(Params.scope, "QUIC owner statistics: owner={d} accepted={d} requests={d}", .{ self.connections.id, self.stats.accepted, self.stats.requests_total });
                self.done.store(true, .seq_cst);
                self.socket_owner.wake() catch platform.compat.process.terminateFailure();
            }
        }

        fn flush(self: *Self, conn: *Connection) void {
            Params.flushConnection(conn);
            self.writes.update(conn);
            self.deadlines.update(conn, if (conn.closed) null else platform.bindings.quic.c.ngtcp2_conn_get_expiry2(conn.conn));
        }
    };
}
