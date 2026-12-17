// DoQ client QUIC connection object and ngtcp2 callbacks.

const protocol_error = platform.bindings.protocol_error;
const std = @import("std");
const retirement = @import("../../../runtime/socket_retirement.zig");
const platform = @import("../../../platform/mod.zig");
const socks5 = @import("../../../transport/socks5/mod.zig");
const tls_context = @import("../../../transport/tls/context.zig");
const quic_tls = @import("../quic/tls.zig");
const quic_udp_channel = @import("../quic/udp_channel.zig");
const quic_client_connection = @import("../quic/client_connection.zig");
const reuse_limits = @import("../reuse_limits.zig");
const dns_framing = @import("../../../wire/dns/mod.zig").framing;

const ngtcp2 = platform.bindings.quic;
const boringssl = platform.bindings.ssl;
const compat_socket = platform.compat.socket;
const compat_random = platform.compat.random;
const compat_time = platform.compat.time;
const dns_resolve = platform.compat.dns_resolve;

fn timeoutDeadlineNs(timeout_ms: u32) u64 {
    return compat_time.monotonicNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
}

pub fn Connection(comptime Owner: type, comptime StreamContext: type) type {
    return struct {
        owner: *Owner,
        conn: ?*ngtcp2.Connection,
        ssl: *boringssl.SSL,
        socket: compat_socket.socket_t,
        socket_retirement: ?retirement.Sink = null,
        io_turn: quic_udp_channel.IoTurn = .{},
        pending_packet: quic_udp_channel.PendingPacket = .{},
        recv_buf: [quic_client_connection.RECV_BUFFER_BYTES]u8 = undefined,
        proxy_assoc: ?socks5.UdpAssociate = null,
        path_storage: ngtcp2.PathStorage,
        local_addr: dns_resolve.Address,
        remote_addr: dns_resolve.Address,
        // C callback return codes cannot carry the original allocation failure.
        callback_error: ?anyerror = null,
        handshake_complete: bool = false,
        handshake_deadline_ns: u64 = 0,
        timeout_ms: u32,
        allocator: std.mem.Allocator,
        conn_ref: ngtcp2.c.ngtcp2_crypto_conn_ref = undefined,

        const Self = @This();

        pub fn init(
            owner: *Owner,
            allocator: std.mem.Allocator,
            ssl_ctx: *boringssl.SSL_CTX,
            remote_addr: dns_resolve.Address,
            tls_config_opt: ?tls_context.TLSConfig,
            proxy_opt: ?socks5.ProxyConfig,
            proxy_addr_opt: ?dns_resolve.Address,
            timeout_ms: u32,
        ) !*Self {
            const self = try allocator.create(Self);
            errdefer allocator.destroy(self);

            self.owner = owner;
            self.pending_packet = .{};
            self.io_turn = .{};
            self.allocator = allocator;
            self.timeout_ms = timeout_ms;
            self.callback_error = null;
            self.handshake_complete = false;
            self.handshake_deadline_ns = timeoutDeadlineNs(timeout_ms);

            const ssl_handle = try quic_tls.initClientSsl(allocator, ssl_ctx, tls_config_opt, owner.config.address);
            errdefer boringssl.SSL_free(ssl_handle);

            var udp_channel = try quic_udp_channel.open(allocator, remote_addr, proxy_opt, proxy_addr_opt, timeout_ms);
            udp_channel.bindRetirement(owner.config.socket_retirement);
            const socket = udp_channel.socket;
            const proxy_assoc = udp_channel.proxy_assoc;
            errdefer udp_channel.deinit();

            self.ssl = ssl_handle;
            self.socket = socket;
            self.socket_retirement = udp_channel.socket_retirement;
            self.proxy_assoc = proxy_assoc;
            self.local_addr = udp_channel.local_addr;
            self.remote_addr = remote_addr;

            const local_socklen: ngtcp2.c.socklen_t = std.math.cast(ngtcp2.c.socklen_t, self.local_addr.getOsSockLen()) orelse return error.AddressTooLarge;
            const remote_socklen: ngtcp2.c.socklen_t = std.math.cast(ngtcp2.c.socklen_t, self.remote_addr.getOsSockLen()) orelse return error.AddressTooLarge;

            ngtcp2.path_storage_zero(&self.path_storage);
            ngtcp2.path_storage_init(
                &self.path_storage,
                @ptrCast(self.local_addr.sockaddrConst()),
                local_socklen,
                @ptrCast(self.remote_addr.sockaddrConst()),
                remote_socklen,
                null,
            );

            self.conn_ref.get_conn = getCryptoConn;
            self.conn_ref.user_data = self;
            if (boringssl.SSL_set_app_data(self.ssl, &self.conn_ref) != 1) {
                return error.SSLSetAppDataFailed;
            }

            try self.initNgtcp2Connection();

            return self;
        }

        fn initNgtcp2Connection(self: *Self) !void {
            var callbacks: ngtcp2.Callbacks = undefined;
            @memset(@as([*]u8, @ptrCast(&callbacks))[0..@sizeOf(ngtcp2.Callbacks)], 0);

            callbacks.client_initial = ngtcp2.c.ngtcp2_crypto_client_initial_cb;
            callbacks.recv_crypto_data = ngtcp2.c.ngtcp2_crypto_recv_crypto_data_cb;
            callbacks.encrypt = ngtcp2.c.ngtcp2_crypto_encrypt_cb;
            callbacks.decrypt = ngtcp2.c.ngtcp2_crypto_decrypt_cb;
            callbacks.hp_mask = ngtcp2.c.ngtcp2_crypto_hp_mask_cb;
            callbacks.recv_stream_data = recvStreamDataCallback;
            callbacks.acked_stream_data_offset = ackedStreamDataOffsetCallback;
            callbacks.stream_close = streamCloseCallback;
            callbacks.stream_reset = streamResetCallback;
            callbacks.stream_stop_sending = streamStopSendingCallback;
            callbacks.rand = randCallback;
            callbacks.get_new_connection_id2 = getNewConnectionId2Callback;
            callbacks.update_key = ngtcp2.c.ngtcp2_crypto_update_key_cb;
            callbacks.recv_retry = ngtcp2.c.ngtcp2_crypto_recv_retry_cb;
            callbacks.delete_crypto_aead_ctx = ngtcp2.c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
            callbacks.delete_crypto_cipher_ctx = ngtcp2.c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
            callbacks.get_path_challenge_data2 = ngtcp2.c.ngtcp2_crypto_get_path_challenge_data2_cb;
            callbacks.extend_max_stream_data = extendMaxStreamDataCallback;
            callbacks.recv_stop_sending = recvStopSendingCallback;
            callbacks.version_negotiation = versionNegotiationCallback;

            var settings: ngtcp2.Settings = undefined;
            ngtcp2.settings_default(&settings);
            settings.initial_ts = ngtcp2.timestamp();
            settings.log_printf = null;

            var params: ngtcp2.TransportParams = undefined;
            ngtcp2.transport_params_default(&params);
            params.initial_max_stream_data_bidi_local = dns_framing.MAX_FRAMED_MESSAGE_BYTES;
            params.initial_max_stream_data_bidi_remote = 0;
            params.initial_max_stream_data_uni = 0;
            params.initial_max_data = 20 * 1024 * 1024;
            params.initial_max_streams_bidi = 0;
            params.initial_max_streams_uni = 0;
            params.max_idle_timeout = reuse_limits.IDLE_TIMEOUT_NS;

            var scid_data: [quic_client_connection.CID_BYTES]u8 = undefined;
            compat_random.bytes(scid_data[0..]);
            var scid: ngtcp2.ConnectionID = undefined;
            _ = ngtcp2.cid_init(&scid, &scid_data, scid_data.len);

            var dcid_data: [quic_client_connection.CID_BYTES]u8 = undefined;
            compat_random.bytes(dcid_data[0..]);
            var dcid: ngtcp2.ConnectionID = undefined;
            _ = ngtcp2.cid_init(&dcid, &dcid_data, dcid_data.len);

            var conn: ?*ngtcp2.Connection = null;
            const rv = ngtcp2.conn_client_new(
                &conn,
                &dcid,
                &scid,
                &self.path_storage.path,
                ngtcp2.c.NGTCP2_PROTO_VER_V1,
                &callbacks,
                &settings,
                &params,
                &self.owner.objects.quic_memory.api,
                self,
            );

            if (rv != 0) return protocol_error.fromCode(.quic, rv, error.NgtcpConnectionFailed);
            self.conn = conn;
            ngtcp2.c.ngtcp2_conn_set_tls_native_handle(self.conn.?, self.ssl);
        }

        pub fn deinit(self: *Self) void {
            ngtcp2.conn_del(self.conn.?);
            boringssl.SSL_free(self.ssl);
            if (self.proxy_assoc) |*assoc| {
                assoc.deinit();
                self.proxy_assoc = null;
            } else {
                retirement.close(self.socket_retirement, self.socket);
            }
            self.allocator.destroy(self);
        }

        fn getCryptoConn(conn_ref: [*c]ngtcp2.c.ngtcp2_crypto_conn_ref) callconv(.c) ?*ngtcp2.Connection {
            if (conn_ref == null or conn_ref.*.user_data == null) return null;
            const self: *Self = @ptrCast(@alignCast(conn_ref.*.user_data.?));
            return self.conn;
        }

        fn recvStreamDataCallback(
            conn: ?*ngtcp2.Connection,
            flags: u32,
            stream_id: i64,
            offset: u64,
            data: [*c]const u8,
            datalen: usize,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = offset;

            // Always return consumed bytes to connection-level MAX_DATA even for detached/canceled streams.
            defer if (conn) |qconn| {
                _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(qconn, stream_id, datalen);
                _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(qconn, datalen);
            };

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const ctx: *StreamContext = if (stream_user_data) |ud|
                @ptrCast(@alignCast(ud))
            else
                return 0;
            defer self.owner.noteStreamChanged(ctx);

            if (datalen != 0 and data == null) return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const payload: []const u8 = if (datalen == 0) &[_]u8{} else data[0..datalen];
            const fin = (flags & ngtcp2.c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
            if (ctx.failed == null and !ctx.canceled and !ctx.reaped) {
                ctx.receiveResponseData(payload, fin) catch |err| {
                    ctx.failed = err;
                    if (err == error.OutOfMemory) {
                        self.callback_error = err;
                        return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                };
            }

            return 0;
        }

        fn streamCloseCallback(
            conn: ?*ngtcp2.Connection,
            flags: u32,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = flags;
            _ = stream_id;
            _ = app_error_code;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const ctx: *StreamContext = if (stream_user_data) |ud|
                @ptrCast(@alignCast(ud))
            else
                return 0;
            defer self.owner.noteStreamChanged(ctx);

            ctx.noteStreamClosed();
            return 0;
        }

        fn ackedStreamDataOffsetCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            offset: u64,
            datalen: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_id;
            _ = offset;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const ctx: *StreamContext = if (stream_user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            defer self.owner.noteStreamChanged(ctx);
            if (ctx.acknowledgeRequest(datalen)) return 0;
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }

        fn failStreamWriteSide(self: *Self, ctx: *StreamContext) void {
            self.owner.clearStreamWritePending(ctx);
            if (!ctx.response_complete and ctx.failed == null and !ctx.canceled) {
                ctx.failed = error.ConnectionClosed;
            }
        }

        fn streamResetCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            final_size: u64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_id;
            _ = final_size;
            _ = app_error_code;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const ctx: *StreamContext = if (stream_user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            defer self.owner.noteStreamChanged(ctx);
            failStreamWriteSide(self, ctx);
            return 0;
        }

        fn handleStopSending(self: *Self, conn: ?*ngtcp2.Connection, stream_id: i64, app_error_code: u64, stream_user_data: ?*anyopaque) c_int {
            if (conn orelse self.conn) |qconn| {
                const rv = ngtcp2.conn_shutdown_stream_write(qconn, 0, stream_id, app_error_code);
                if (rv != 0 and rv != ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND) {
                    self.callback_error = self.callback_error orelse protocol_error.fromCode(.quic, rv, error.StreamOperationFailed);
                    return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }

            const ctx: *StreamContext = if (stream_user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            defer self.owner.noteStreamChanged(ctx);
            failStreamWriteSide(self, ctx);
            return 0;
        }

        fn streamStopSendingCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_id;
            _ = app_error_code;
            // Local STOP_SENDING notification from ngtcp2; do not call shutdown_stream_write.
            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const ctx: *StreamContext = if (stream_user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            defer self.owner.noteStreamChanged(ctx);
            failStreamWriteSide(self, ctx);
            return 0;
        }

        fn recvStopSendingCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const self: *Self = @ptrCast(@alignCast(user_data.?));
            return handleStopSending(self, conn, stream_id, app_error_code, stream_user_data);
        }

        fn extendMaxStreamDataCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            max_data: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_id;
            _ = max_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const ctx: *StreamContext = if (stream_user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            defer self.owner.noteStreamChanged(ctx);
            if (!ctx.reaped and ctx.failed == null and !ctx.canceled and !ctx.response_complete) {
                if (ctx.request_offset < ctx.request_data.len) self.owner.markStreamWritePending(ctx);
            }
            return 0;
        }

        fn randCallback(
            dest: [*c]u8,
            destlen: usize,
            ctx: [*c]const ngtcp2.c.ngtcp2_rand_ctx,
        ) callconv(.c) void {
            _ = ctx;
            compat_random.bytes(dest[0..destlen]);
        }

        fn getNewConnectionId2Callback(
            conn: ?*ngtcp2.Connection,
            cid: [*c]ngtcp2.ConnectionID,
            token: [*c]ngtcp2.c.ngtcp2_stateless_reset_token,
            cidlen: usize,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = user_data;

            var data: [32]u8 = undefined;
            compat_random.bytes(data[0..cidlen]);
            _ = ngtcp2.cid_init(cid, &data, cidlen);
            compat_random.bytes(token.*.data[0..]);
            return 0;
        }

        fn versionNegotiationCallback(
            conn: ?*ngtcp2.Connection,
            version: u32,
            client_dcid: [*c]const ngtcp2.c.ngtcp2_cid,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            return ngtcp2.c.ngtcp2_crypto_version_negotiation_cb(conn, version, client_dcid, user_data);
        }
    };
}
