// DoH3 QUIC/H3 connection bootstrap and stream allocation.

const listener_utils = @import("../../../runtime/listener/mod.zig");
const quic_runtime = @import("../../../transport/quic/runtime.zig");
const platform = @import("../../../platform/mod.zig");
const callback_handlers = @import("callbacks.zig");

const compat_socket = platform.compat.socket;
const ngtcp2 = platform.bindings.quic;
const nghttp3 = platform.bindings.http3;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn create(
            ctx: *const Ctx.LoopCtx,
            owner: *Ctx.Routes.Owner,
            route: @import("../../quic/connection_routes.zig").Lease,
            remote_addr: compat_socket.sockaddr_storage,
            remote_len: compat_socket.socklen_t,
            wire_dcid: ngtcp2.ConnectionID,
            client_scid: ngtcp2.ConnectionID,
            retry: ?quic_runtime.ValidatedRetry,
        ) !*Ctx.Connection {
            const allocator = ctx.allocator;
            const result_ctx = ctx.result_ctx;
            const self = try allocator.create(Ctx.Connection);
            errdefer allocator.destroy(self);

            // ngtcp2 may invoke callbacks during conn_server_new. Seed the fields
            // callbacks need before the full value assignment below.
            self.routes = owner.routes;
            self.route = route;

            var callbacks = quic_runtime.initServerCallbacks(Ctx.Connection, Ctx.Handlers.recvStreamDataCallback, Ctx.Handlers.streamCloseCallback, Ctx.Handlers.ackedStreamDataOffsetCallback, Ctx.Handlers.extendMaxStreamDataCallback);
            callbacks.extend_max_remote_streams_bidi = Ctx.Handlers.extendMaxRemoteStreamsBidiCallback;
            callbacks.stream_reset = Ctx.Handlers.quicStreamResetCallback;
            callbacks.recv_stop_sending = Ctx.Handlers.quicRecvStopSendingCallback;
            callbacks.stream_stop_sending = Ctx.Handlers.quicStreamStopSendingCallback;
            callbacks.handshake_completed = Ctx.Handlers.handshakeCompletedCallback;
            callbacks.recv_tx_key = Ctx.Handlers.recvTxKeyCallback;
            const bootstrap = try quic_runtime.initServerConnectionBootstrap(
                Ctx.Connection,
                self,
                ctx.ssl_ctx,
                ctx.local_addr.storage,
                ctx.local_addr.len,
                remote_addr,
                remote_len,
                wire_dcid,
                client_scid,
                retry,
                &callbacks,
                &result_ctx.quic_memory.api,
                .{
                    .initial_max_stream_data_bidi_local = 0,
                    .initial_max_stream_data_bidi_remote = quic_runtime.HTTP3_STREAM_WINDOW_BYTES,
                    .initial_max_stream_data_uni = quic_runtime.HTTP3_STREAM_WINDOW_BYTES,
                    .initial_max_data = 20 * 1024 * 1024,
                    .initial_max_streams_bidi = @intCast(result_ctx.runtime.queries.?.limit),
                    .initial_max_streams_uni = 16,
                    .max_idle_timeout = Ctx.max_idle_timeout,
                },
            );
            errdefer bootstrap.deinit();

            var h3_callbacks: nghttp3.ConnectionCallbacks = undefined;
            @memset(@as([*]u8, @ptrCast(&h3_callbacks))[0..@sizeOf(nghttp3.ConnectionCallbacks)], 0);
            h3_callbacks.recv_data = Ctx.Handlers.http3RecvDataCallback;
            h3_callbacks.deferred_consume = Ctx.Handlers.http3DeferredConsumeCallback;
            h3_callbacks.recv_header = Ctx.Handlers.http3RecvHeaderCallback;
            h3_callbacks.stop_sending = Ctx.Handlers.http3StopSendingCallback;
            h3_callbacks.end_stream = Ctx.Handlers.http3EndStreamCallback;
            h3_callbacks.reset_stream = Ctx.Handlers.http3ResetStreamCallback;
            h3_callbacks.stream_close = Ctx.Handlers.http3StreamCloseCallback;
            h3_callbacks.rand = callback_handlers.randCallback;

            var h3_settings: nghttp3.ConnectionSettings = undefined;
            nghttp3.settings_default(&h3_settings);
            h3_settings.qpack_max_dtable_capacity = 0;
            h3_settings.qpack_blocked_streams = 0;

            var h3_conn_ptr: ?*nghttp3.Connection = null;
            const h3_rv = nghttp3.c.nghttp3_conn_server_new_versioned(
                @as([*c]?*nghttp3.Connection, @ptrCast(&h3_conn_ptr)),
                nghttp3.c.NGHTTP3_CALLBACKS_VERSION,
                @as([*c]const nghttp3.ConnectionCallbacks, @ptrCast(&h3_callbacks)),
                nghttp3.c.NGHTTP3_SETTINGS_VERSION,
                @as([*c]const nghttp3.ConnectionSettings, @ptrCast(&h3_settings)),
                &result_ctx.quic_memory.http3_api,
                self,
            );

            if (h3_rv != 0) return platform.bindings.protocol_error.fromCode(.http3, h3_rv, error.Nghttp3ConnectionFailed);
            errdefer nghttp3.conn_del(h3_conn_ptr.?);

            const local_transport = ngtcp2.c.ngtcp2_conn_get_local_transport_params2(bootstrap.conn);
            nghttp3.conn_set_max_client_streams_bidi(h3_conn_ptr.?, local_transport.*.initial_max_streams_bidi);

            self.* = .{
                .allocator = allocator,
                .dispatcher = ctx.dispatcher,
                .listener_name = ctx.listener_name,
                .result_ctx = result_ctx,
                .stats = ctx.stats,
                .dirty_conns = ctx.dirty_conns,
                .routes = owner.routes,
                .route = route,
                .conn = bootstrap.conn,
                .h3 = h3_conn_ptr.?,
                .ssl = bootstrap.ssl,
                .sender = ctx.sender,
                .path_storage = undefined,
                .local_addr = ctx.local_addr.storage,
                .local_len = ctx.local_addr.len,
                .remote_addr = remote_addr,
                .remote_len = remote_len,
                .conn_ref = bootstrap.conn_ref,
                .server_scid = bootstrap.server_scid,
                .streams = Ctx.StreamMap.init(result_ctx.stream_storage),
            };

            try quic_runtime.initPathStorage(&self.path_storage, &self.local_addr, self.local_len, &self.remote_addr, self.remote_len);

            listener_utils.peer_log.logConnectionOpened(Ctx.scope, "DoH3/QUIC", .{ .storage = self.remote_addr, .len = self.remote_len });
            return self;
        }
    };
}
