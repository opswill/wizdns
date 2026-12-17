// src/ingress/doq/connection_factory.zig - DoQ QUIC connection bootstrap.

const std = @import("std");
const intrusive_list = @import("../../runtime/intrusive_list.zig");
const query_mod = @import("../../query/mod.zig");
const listener_utils = @import("../../runtime/listener/mod.zig");
const quic_runtime = @import("../../transport/quic/runtime.zig");
const platform = @import("../../platform/mod.zig");
const dns_framing = @import("../../wire/dns/mod.zig").framing;

const compat_socket = platform.compat.socket;
const ngtcp2 = platform.bindings.quic;
const boringssl = platform.bindings.ssl;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn create(
            allocator: std.mem.Allocator,
            sender: *@import("../quic/send_queue.zig").Queue.Endpoint,
            local_addr: compat_socket.sockaddr_storage,
            local_len: compat_socket.socklen_t,
            remote_addr: compat_socket.sockaddr_storage,
            remote_len: compat_socket.socklen_t,
            wire_dcid: ngtcp2.ConnectionID,
            client_scid: ngtcp2.ConnectionID,
            retry: ?quic_runtime.ValidatedRetry,
            ssl_ctx: *boringssl.SSL_CTX,
            dispatcher: *query_mod.Dispatcher,
            listener_name: []const u8,
            routes: *Ctx.Routes,
            route: @import("../quic/connection_routes.zig").Lease,
            result_ctx: *Ctx.ResultCtx,
            stats: *Ctx.ListenerStats,
            dirty_conns: *intrusive_list.List(Ctx.Connection, "dirty_link"),
        ) !*Ctx.Connection {
            const self = try allocator.create(Ctx.Connection);
            errdefer allocator.destroy(self);

            // ngtcp2 may invoke callbacks during conn_server_new. Seed the fields
            // callbacks need before the full value assignment below.
            self.routes = routes;
            self.route = route;

            var callbacks = quic_runtime.initServerCallbacks(Ctx.Connection, Ctx.Handlers.recvStreamDataCallback, Ctx.Handlers.streamCloseCallback, Ctx.Handlers.ackedStreamDataOffsetCallback, Ctx.Handlers.extendMaxStreamDataCallback);
            callbacks.handshake_completed = Ctx.Handlers.handshakeCompletedCallback;
            callbacks.stream_reset = Ctx.Handlers.quicStreamResetCallback;
            callbacks.recv_stop_sending = Ctx.Handlers.quicRecvStopSendingCallback;
            callbacks.stream_stop_sending = Ctx.Handlers.quicStreamStopSendingCallback;
            callbacks.recv_tx_key = Ctx.Handlers.recvTxKeyCallback;
            const bootstrap = try quic_runtime.initServerConnectionBootstrap(
                Ctx.Connection,
                self,
                ssl_ctx,
                local_addr,
                local_len,
                remote_addr,
                remote_len,
                wire_dcid,
                client_scid,
                retry,
                &callbacks,
                &result_ctx.quic_memory.api,
                .{
                    .initial_max_stream_data_bidi_local = 0,
                    .initial_max_stream_data_bidi_remote = dns_framing.MAX_FRAMED_MESSAGE_BYTES,
                    .initial_max_stream_data_uni = 0,
                    .initial_max_data = 20 * 1024 * 1024,
                    .initial_max_streams_bidi = @intCast(result_ctx.runtime.queries.?.limit),
                    .initial_max_streams_uni = 0,
                    .max_idle_timeout = Ctx.max_idle_timeout,
                },
            );
            var bootstrap_owned = true;
            errdefer if (bootstrap_owned) {
                ngtcp2.conn_del(bootstrap.conn);
                boringssl.SSL_free(bootstrap.ssl);
            };

            self.* = .{
                .allocator = allocator,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .result_ctx = result_ctx,
                .stats = stats,
                .pending_jobs = std.atomic.Value(u32).init(0),
                .deadline_link = .{},
                .dirty_conns = dirty_conns,
                .dirty_queued = false,
                .routes = routes,
                .route = route,
                .conn = bootstrap.conn,
                .ssl = bootstrap.ssl,
                .sender = sender,
                .path_storage = undefined,
                .local_addr = local_addr,
                .local_len = local_len,
                .remote_addr = remote_addr,
                .remote_len = remote_len,
                .conn_ref = bootstrap.conn_ref,
                .server_scid = bootstrap.server_scid,
                .initial_dcid = wire_dcid,
                .streams = Ctx.StreamMap.init(result_ctx.stream_storage),
                .pending_output = .{},
                .closed = false,
            };

            try quic_runtime.initPathStorage(&self.path_storage, &self.local_addr, self.local_len, &self.remote_addr, self.remote_len);

            listener_utils.peer_log.logConnectionOpened(Ctx.scope, "DoQ/QUIC", .{ .storage = self.remote_addr, .len = self.remote_len });
            bootstrap_owned = false;
            return self;
        }
    };
}
