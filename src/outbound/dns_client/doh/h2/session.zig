// DoH/2 connection/session bootstrap.

const socket_retirement = @import("../../../../runtime/socket_retirement.zig");

const doh2_stream = @import("stream.zig");
const platform = @import("../../../../platform/mod.zig");
const socks5 = @import("../../../../transport/socks5/mod.zig");
const TLSSession = @import("../../../../transport/tls/context.zig").TLSSession;
const alpn = @import("../../../../wire/mod.zig").alpn;

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const compat_time = platform.compat.time;
const protocol_error = platform.bindings.protocol_error;
const nghttp2 = platform.bindings.http2;

pub const Phase = enum {
    idle,
    connecting,
    handshaking,
    active,
};

pub fn Handler(comptime Client: type, comptime Callbacks: type) type {
    return struct {
        pub fn close(client: *Client) void {
            if (client.session) |sess| {
                nghttp2.nghttp2_session_del(sess);
                client.session = null;
            }
            if (client.callbacks) |cbs| {
                nghttp2.nghttp2_session_callbacks_del(cbs);
                client.callbacks = null;
            }
            if (client.tls_session) |*session| {
                session.deinit();
                client.tls_session = null;
            }
            if (client.proxy_connect) |*proxy_connect| {
                proxy_connect.deinit();
                client.proxy_connect = null;
            }
            if (client.socket_fd) |fd| {
                socket_retirement.close(client.config.socket_retirement, fd);
                client.socket_fd = null;
            }
            client.io_continuation = false;
            client.io_turn_remaining = 0;
            client.callback_error = null;
            client.phase = .idle;
            client.connected = false;
            client.peer_settings_received = false;
            doh2_stream.clearOrFreeBuffer(&client.pending_send, client.allocator, doh2_stream.PENDING_SEND_RETAIN_BYTES);
            client.pending_send_off = 0;
            client.pending_io_wait = .none;
            client.pending_write_wait = .none;
        }

        pub fn startConnection(client: *Client) !void {
            if (client.phase != .idle) return;
            close(client);

            if (client.config.proxy) |proxy| {
                client.proxy_connect = socks5.AsyncNegotiation.initResolved(proxy, client.address, client.proxy_address orelse return error.InvalidState);
                client.proxy_connect.?.socket_retirement = client.config.socket_retirement;
            } else {
                const fd = try compat_socket.socketNonBlockingCloseOnExec(
                    client.address.family(),
                    compat_socket.SOCK.STREAM,
                    compat_socket.IPPROTO.TCP,
                );
                errdefer compat_socket.close(fd);

                compat_socket.setTcpNoDelay(fd, true) catch {};
                compat_socket.connect(fd, client.address.sockaddrConst(), client.address.getOsSockLen()) catch |err| {
                    if (err != error.WouldBlock and err != error.Interrupted) return err;
                };
                client.socket_fd = fd;
            }

            client.phase = .connecting;
            client.connected = false;
            client.pending_io_wait = .write;
        }

        pub fn driveConnectionSetup(client: *Client, readable: bool, writable: bool) !void {
            while (true) {
                switch (client.phase) {
                    .idle => return,
                    .connecting => {
                        const sockfd = if (client.proxy_connect) |*proxy_connect| blk: {
                            switch (try proxy_connect.drive(readable, writable)) {
                                .pending => return,
                                .connected => {},
                            }
                            const connected_fd = try proxy_connect.takeSocket();
                            proxy_connect.deinit();
                            client.proxy_connect = null;
                            client.socket_fd = connected_fd;
                            break :blk connected_fd;
                        } else blk: {
                            if (!readable and !writable) return;
                            const fd = client.socket_fd orelse return error.ProtocolHandlerNotInitialized;
                            if (!try compat_net.connectCompleted(fd)) {
                                if (readable) return error.ConnectFailed;
                                return;
                            }
                            break :blk fd;
                        };
                        compat_socket.setTcpNoDelay(sockfd, true) catch {};
                        try initTlsSession(client, sockfd);
                        client.phase = .handshaking;
                        client.pending_io_wait = .write;
                    },
                    .handshaking => {
                        const tls_session = &(client.tls_session orelse return error.ProtocolHandlerNotInitialized);
                        tls_session.connect() catch |err| {
                            if (err == error.WouldBlockRead) {
                                client.pending_io_wait = .read;
                                return;
                            }
                            if (err == error.WouldBlockWrite) {
                                client.pending_io_wait = .write;
                                return;
                            }
                            return err;
                        };

                        try finishTlsAndHttp2(client, tls_session);
                        client.pending_io_wait = .none;
                        client.phase = .active;
                        client.connected = true;
                        client.last_used_ns = compat_time.monotonicNs();
                        return;
                    },
                    .active => return,
                }
            }
        }

        fn initTlsSession(client: *Client, sockfd: compat_socket.socket_t) !void {
            const tls_ctx = &client.tls_ctx.?;
            client.tls_session_cache.attach(tls_ctx.ctx);
            var tls_session = try TLSSession.init(
                tls_ctx,
                sockfd,
                client.config.tls_config.?.server_name orelse client.config.address,
            );
            errdefer tls_session.deinit();

            if (tls_session.ssl) |handle| client.tls_session_cache.applyTo(handle);

            client.tls_session = tls_session;
        }

        fn finishTlsAndHttp2(client: *Client, tls_session: *TLSSession) !void {
            const negotiated_alpn = tls_session.getSelectedAlpn();
            if (!alpn.isHttp2(negotiated_alpn)) {
                if (negotiated_alpn.len == 0 or alpn.isHttp1(negotiated_alpn)) return error.AlpnNegotiatedHttp1;
                return error.UnsupportedProtocol;
            }

            var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
            const callbacks_result = nghttp2.nghttp2_session_callbacks_new(&callbacks);
            if (callbacks_result != 0) return protocol_error.fromCode(.http2, callbacks_result, error.Nghttp2CallbacksInitFailed);
            errdefer nghttp2.nghttp2_session_callbacks_del(callbacks);

            nghttp2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, Callbacks.onDataChunkRecvCallback);
            nghttp2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, Callbacks.onStreamCloseCallback);
            nghttp2.nghttp2_session_callbacks_set_on_header_callback(callbacks, Callbacks.onHeaderCallback);
            nghttp2.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, Callbacks.onFrameRecvCallback);
            nghttp2.nghttp2_session_callbacks_set_rand_callback(callbacks, randCallback);

            var options: ?*nghttp2.nghttp2_option = null;
            const options_result = nghttp2.nghttp2_option_new(&options);
            if (options_result != 0) return protocol_error.fromCode(.http2, options_result, error.Nghttp2OptionInitFailed);
            defer nghttp2.nghttp2_option_del(options);
            nghttp2.nghttp2_option_set_max_deflate_dynamic_table_size(options, 0);

            var session: ?*nghttp2.nghttp2_session = null;
            const session_result = nghttp2.nghttp2_session_client_new2(&session, callbacks, client, options);
            if (session_result != 0) return protocol_error.fromCode(.http2, session_result, error.Nghttp2SessionInitFailed);
            errdefer nghttp2.nghttp2_session_del(session);

            const settings = [_]nghttp2.nghttp2_settings_entry{
                .{
                    .settings_id = nghttp2.NGHTTP2_SETTINGS_HEADER_TABLE_SIZE,
                    .value = 0,
                },
                .{
                    .settings_id = nghttp2.NGHTTP2_SETTINGS_ENABLE_PUSH,
                    .value = 0,
                },
            };
            const settings_result = nghttp2.nghttp2_submit_settings(session, nghttp2.NGHTTP2_FLAG_NONE, &settings, settings.len);
            if (settings_result != 0) return protocol_error.fromCode(.http2, settings_result, error.Nghttp2SubmitSettingsFailed);

            client.callbacks = callbacks;
            client.session = session;
        }

        fn randCallback(dest: [*c]u8, destlen: usize) callconv(.c) void {
            platform.compat.random.bytes(dest[0..destlen]);
        }
    };
}
