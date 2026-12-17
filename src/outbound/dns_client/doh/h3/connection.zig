// outbound/dns_client/doh/h3/connection.zig - DoH3 QUIC/HTTP3 connection lifecycle and callbacks

const protocol_error = platform.bindings.protocol_error;
const std = @import("std");
const retirement = @import("../../../../runtime/socket_retirement.zig");
const quic_tls = @import("../../quic/tls.zig");
const platform = @import("../../../../platform/mod.zig");
const socks5 = @import("../../../../transport/socks5/mod.zig");
const tls_context = @import("../../../../transport/tls/context.zig");
const quic_runtime = @import("../../../../transport/quic/runtime.zig");
const quic_udp_channel = @import("../../quic/udp_channel.zig");
const quic_client_connection = @import("../../quic/client_connection.zig");
const reuse_limits = @import("../../reuse_limits.zig");
const doh3_response = @import("response.zig");

const ngtcp2 = platform.bindings.quic;
const nghttp3 = platform.bindings.http3;
const boringssl = platform.bindings.ssl;
const compat_socket = platform.compat.socket;
const compat_random = platform.compat.random;
const compat_time = platform.compat.time;
const dns_resolve = platform.compat.dns_resolve;

pub fn Http3Connection(comptime Client: type) type {
    return struct {
        owner: *Client,
        ngtcp2_conn: ?*ngtcp2.Connection,
        nghttp3_conn: ?*nghttp3.Connection,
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
        control_stream_id: i64 = -1,
        qpack_enc_stream_id: i64 = -1,
        qpack_dec_stream_id: i64 = -1,
        // C callback return codes cannot carry the original allocation failure.
        callback_error: ?anyerror = null,
        handshake_complete: bool = false,
        http3_ready: bool = false,
        handshake_deadline_ns: u64 = 0,
        timeout_ms: u32,
        allocator: std.mem.Allocator,
        conn_ref: ngtcp2.c.ngtcp2_crypto_conn_ref = undefined,

        const Self = @This();

        pub fn init(
            owner: *Client,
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
            self.ngtcp2_conn = null;
            self.nghttp3_conn = null;
            self.timeout_ms = timeout_ms;
            self.callback_error = null;
            self.handshake_complete = false;
            self.http3_ready = false;
            self.handshake_deadline_ns = compat_time.monotonicNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;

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
            errdefer if (self.ngtcp2_conn) |conn| {
                ngtcp2.conn_del(conn);
                self.ngtcp2_conn = null;
            };
            try self.initNghttp3Connection();

            return self;
        }

        fn initNgtcp2Connection(self: *Self) !void {
            var callbacks: ngtcp2.Callbacks = undefined;
            @memset(@as([*]u8, @ptrCast(&callbacks))[0..@sizeOf(ngtcp2.Callbacks)], 0);

            callbacks.client_initial = clientInitialCallback;
            callbacks.recv_crypto_data = ngtcp2.c.ngtcp2_crypto_recv_crypto_data_cb;
            callbacks.encrypt = ngtcp2.c.ngtcp2_crypto_encrypt_cb;
            callbacks.decrypt = ngtcp2.c.ngtcp2_crypto_decrypt_cb;
            callbacks.hp_mask = ngtcp2.c.ngtcp2_crypto_hp_mask_cb;
            callbacks.recv_stream_data = recvStreamDataCallback;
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
            callbacks.handshake_completed = handshakeCompletedCallback;
            callbacks.acked_stream_data_offset = ackedStreamDataOffsetCallback;
            callbacks.extend_max_stream_data = extendMaxStreamDataCallback;
            callbacks.version_negotiation = ngtcp2.c.ngtcp2_crypto_version_negotiation_cb;

            var settings: ngtcp2.Settings = undefined;
            ngtcp2.settings_default(&settings);
            settings.initial_ts = ngtcp2.timestamp();
            settings.log_printf = null;

            var params: ngtcp2.TransportParams = undefined;
            ngtcp2.transport_params_default(&params);
            params.initial_max_stream_data_bidi_local = quic_runtime.HTTP3_STREAM_WINDOW_BYTES;
            params.initial_max_stream_data_bidi_remote = 0;
            params.initial_max_stream_data_uni = quic_runtime.HTTP3_STREAM_WINDOW_BYTES;
            params.initial_max_data = 10 * 1024 * 1024;
            params.initial_max_streams_bidi = 0;
            params.initial_max_streams_uni = 100;
            params.max_idle_timeout = reuse_limits.IDLE_TIMEOUT_NS;

            var scid_data: [quic_client_connection.CID_BYTES]u8 = undefined;
            compat_random.bytes(scid_data[0..]);
            var scid: ngtcp2.ConnectionID = undefined;
            _ = ngtcp2.cid_init(&scid, &scid_data, scid_data.len);

            var dcid_data: [quic_client_connection.CID_BYTES]u8 = undefined;
            compat_random.bytes(dcid_data[0..]);
            var dcid: ngtcp2.ConnectionID = undefined;
            _ = ngtcp2.cid_init(&dcid, &dcid_data, dcid_data.len);

            var ngtcp2_conn: ?*ngtcp2.Connection = null;
            const rv = ngtcp2.conn_client_new(
                &ngtcp2_conn,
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
            self.ngtcp2_conn = ngtcp2_conn;
            ngtcp2.c.ngtcp2_conn_set_tls_native_handle(self.ngtcp2_conn.?, self.ssl);
        }

        fn initNghttp3Connection(self: *Self) !void {
            var callbacks: nghttp3.ConnectionCallbacks = undefined;
            @memset(@as([*]u8, @ptrCast(&callbacks))[0..@sizeOf(nghttp3.ConnectionCallbacks)], 0);

            callbacks.recv_data = http3RecvDataCallback;
            callbacks.deferred_consume = http3DeferredConsumeCallback;
            callbacks.recv_header = http3RecvHeaderCallback;
            callbacks.stop_sending = http3StopSendingCallback;
            callbacks.reset_stream = http3ResetStreamCallback;
            callbacks.end_stream = http3EndStreamCallback;
            callbacks.acked_stream_data = http3AckedStreamDataCallback;

            var settings: nghttp3.ConnectionSettings = undefined;
            nghttp3.settings_default(&settings);
            settings.qpack_max_dtable_capacity = 0;
            settings.qpack_blocked_streams = 0;

            var nghttp3_conn: ?*nghttp3.Connection = null;
            const rv = nghttp3.conn_client_new(
                &nghttp3_conn,
                &callbacks,
                &settings,
                &self.owner.objects.quic_memory.http3_api,
                self,
            );

            if (rv != 0) return protocol_error.fromCode(.http3, rv, error.Nghttp3ConnectionFailed);
            self.nghttp3_conn = nghttp3_conn;
        }

        pub fn deinit(self: *Self) void {
            if (self.ngtcp2_conn) |conn| {
                ngtcp2.conn_del(conn);
                self.ngtcp2_conn = null;
            }
            if (self.nghttp3_conn) |conn| {
                nghttp3.conn_del(conn);
                self.nghttp3_conn = null;
            }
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
            return self.ngtcp2_conn;
        }

        fn clientInitialCallback(conn: ?*ngtcp2.Connection, user_data: ?*anyopaque) callconv(.c) c_int {
            const self: *Self = @ptrCast(@alignCast(user_data.?));
            self.ngtcp2_conn = conn;
            return ngtcp2.c.ngtcp2_crypto_client_initial_cb(conn.?, user_data);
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
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const qconn = conn orelse self.ngtcp2_conn orelse return -1;
            const h3_conn = self.nghttp3_conn orelse return -1;
            if (datalen != 0 and data == null) return -1;
            const payload_ptr = if (datalen == 0) (&[_]u8{})[0..].ptr else data;
            const fin: c_int = if ((flags & ngtcp2.c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0) 1 else 0;
            const rv = nghttp3.conn_read_stream2(h3_conn, stream_id, payload_ptr, datalen, fin, ngtcp2.timestamp());
            if (rv < 0) {
                self.callback_error = self.callback_error orelse protocol_error.fromCode(.http3, rv, error.Http3ReadFailed);
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            }
            _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(qconn, stream_id, @intCast(rv));
            _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(qconn, @intCast(rv));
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
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            if (self.nghttp3_conn) |h3_conn| {
                const h3_app_error_code = quic_runtime.streamCloseAppErrorCode(flags, app_error_code, nghttp3.c.NGHTTP3_H3_NO_ERROR);
                const rv = nghttp3.conn_close_stream(h3_conn, stream_id, h3_app_error_code);
                if (rv != 0 and rv != nghttp3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) {
                    self.callback_error = self.callback_error orelse protocol_error.fromCode(.http3, rv, error.StreamOperationFailed);
                    return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }

            if (self.owner.findActiveStreamById(stream_id)) |ctx| {
                defer self.owner.noteStreamChanged(ctx);
                ctx.stream_closed = true;
                doh3_response.failOnStreamClosed(ctx);
            }

            return 0;
        }

        fn http3AckedStreamDataCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            datalen: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_id;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const ctx: *Client.AsyncHandle = if (stream_user_data) |ud| @ptrCast(@alignCast(ud)) else return 0;
            defer self.owner.noteStreamChanged(ctx);
            if (ctx.acknowledgeRequest(datalen)) return 0;
            return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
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
            _ = final_size;
            _ = app_error_code;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            {
                const client = self.owner;
                if (client.findActiveStreamById(stream_id)) |ctx| {
                    defer client.noteStreamChanged(ctx);
                    doh3_response.failOnStreamClosed(ctx);
                }
            }
            const h3_conn = self.nghttp3_conn orelse return 0;
            const rv = nghttp3.conn_shutdown_stream_read(h3_conn, stream_id);
            if (rv == 0 or rv == nghttp3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) return 0;
            self.callback_error = self.callback_error orelse protocol_error.fromCode(.http3, rv, error.StreamOperationFailed);
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }

        fn streamStopSendingCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = app_error_code;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const h3_conn = self.nghttp3_conn orelse return 0;
            const rv = nghttp3.conn_shutdown_stream_read(h3_conn, stream_id);
            if (rv == 0 or rv == nghttp3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) return 0;
            self.callback_error = self.callback_error orelse protocol_error.fromCode(.http3, rv, error.StreamOperationFailed);
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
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

        fn handshakeCompletedCallback(
            conn: ?*ngtcp2.Connection,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            const self: *Self = @ptrCast(@alignCast(user_data.?));
            self.handshake_complete = true;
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
            _ = offset;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const h3_conn = self.nghttp3_conn orelse return 0;
            const rv = nghttp3.conn_add_ack_offset(h3_conn, stream_id, datalen);
            if (rv != 0) {
                self.callback_error = self.callback_error orelse protocol_error.fromCode(.http3, rv, error.StreamOperationFailed);
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            }
            return 0;
        }

        fn extendMaxStreamDataCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            max_data: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = max_data;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const h3_conn = self.nghttp3_conn orelse return 0;
            const rv = nghttp3.conn_unblock_stream(h3_conn, stream_id);
            if (rv == 0 or rv == nghttp3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) return 0;
            self.callback_error = self.callback_error orelse protocol_error.fromCode(.http3, rv, error.StreamOperationFailed);
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }

        fn http3RecvDataCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            data: [*c]const u8,
            datalen: usize,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            // Always return consumed bytes to connection-level MAX_DATA even for dropped/canceled streams.
            defer if (self.ngtcp2_conn) |qconn| {
                _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(qconn, stream_id, datalen);
                _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(qconn, datalen);
            };

            const client = self.owner;
            const ctx = client.findActiveStreamById(stream_id) orelse return 0;
            defer client.noteStreamChanged(ctx);
            doh3_response.appendData(ctx, data, datalen) catch |err| switch (err) {
                error.PayloadTooLarge => {
                    ctx.failed = error.PayloadTooLarge;
                    if (self.ngtcp2_conn) |qconn| {
                        _ = ngtcp2.conn_shutdown_stream_read(qconn, 0, stream_id, nghttp3.c.NGHTTP3_H3_REQUEST_CANCELLED);
                    }
                    return 0;
                },
                else => {
                    ctx.failed = err;
                    self.callback_error = self.callback_error orelse err;
                    return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
                },
            };
            return 0;
        }

        fn http3DeferredConsumeCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            nconsumed: usize,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            if (self.ngtcp2_conn) |qconn| {
                _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(qconn, stream_id, nconsumed);
                _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(qconn, nconsumed);
            }
            return 0;
        }

        fn http3RecvHeaderCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            token: i32,
            name: ?*nghttp3.c.nghttp3_rcbuf,
            value: ?*nghttp3.c.nghttp3_rcbuf,
            flags: u8,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = token;
            _ = flags;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const n = doh3_response.rcbufToSlice(name);
            const client = self.owner;
            if (client.findActiveStreamById(stream_id)) |ctx| {
                defer client.noteStreamChanged(ctx);
                const v = doh3_response.rcbufToSlice(value);
                doh3_response.applyHeader(ctx, n, v);
            }
            return 0;
        }

        fn http3StopSendingCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;
            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const qconn = self.ngtcp2_conn orelse return 0;
            const rv = ngtcp2.conn_shutdown_stream_read(qconn, 0, stream_id, app_error_code);
            if (rv == 0 or rv == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND) return 0;
            self.callback_error = self.callback_error orelse protocol_error.fromCode(.quic, rv, error.StreamOperationFailed);
            return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
        }

        fn http3ResetStreamCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;
            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const qconn = self.ngtcp2_conn orelse return 0;
            const rv = ngtcp2.conn_shutdown_stream_write(qconn, 0, stream_id, app_error_code);
            if (rv == 0 or rv == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND) return 0;
            self.callback_error = self.callback_error orelse protocol_error.fromCode(.quic, rv, error.StreamOperationFailed);
            return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
        }

        fn http3EndStreamCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;

            const self: *Self = @ptrCast(@alignCast(user_data.?));
            const client = self.owner;
            if (client.findActiveStreamById(stream_id)) |ctx| {
                defer client.noteStreamChanged(ctx);
                doh3_response.endStream(ctx);
            }
            return 0;
        }
    };
}
