// QUIC connection runtime for ngtcp2 and nghttp3.

const protocol_error = @import("../../platform/bindings/protocol_error.zig");
const std = @import("std");
const platform = @import("../../platform/mod.zig");
const logger = @import("../../observability/logger.zig");
const listener_tls = @import("../tls/listener_config.zig");
const configure_tls_context_security = @import("../tls/context.zig").configureContextSecurity;

const compat_socket = platform.compat.socket;
const compat_random = platform.compat.random;
const ngtcp2 = platform.bindings.quic;
const nghttp3 = platform.bindings.http3;
const boringssl = platform.bindings.ssl;
pub const RETRY_TOKEN_LIFETIME_NS: u64 = 10 * std.time.ns_per_s;
pub const ValidatedRetry = struct { token: []const u8, original_dcid: ngtcp2.ConnectionID, owner: u32 };
pub const MAX_RETRY_TOKEN_BYTES = 4 + ngtcp2.c.NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2;
pub const SERVER_CID_BYTES: usize = 18;
// Consumed HTTP/3 bytes replenish credit; bound each stream's unconsumed/reordered input.
pub const HTTP3_STREAM_WINDOW_BYTES: u64 = 128 * 1024;

// Keep one shared connection window for control and one stream window per physical record.
const NATIVE_CONTROL_BYTES: usize = 20 * 1024 * 1024;

pub fn nativeMemoryBytes(records: usize) !usize {
    if (records == 0) return error.InvalidCapacity;
    return std.math.add(usize, NATIVE_CONTROL_BYTES, try std.math.mul(usize, records, @intCast(HTTP3_STREAM_WINDOW_BYTES)));
}

// Both endpoints retire the connection if any stream fails to open or bind.
pub fn bindHttp3Streams(conn: *ngtcp2.Connection, h3: *nghttp3.Connection) !void {
    var control_stream_id: i64 = undefined;
    var rv = ngtcp2.conn_open_uni_stream(conn, &control_stream_id, null);
    if (rv != 0) return protocol_error.fromCode(.quic, rv, error.OpenControlStreamFailed);

    rv = nghttp3.conn_bind_control_stream(h3, control_stream_id);
    if (rv != 0) return protocol_error.fromCode(.http3, rv, error.BindControlStreamFailed);

    var qpack_enc_stream_id: i64 = undefined;
    var qpack_dec_stream_id: i64 = undefined;
    rv = ngtcp2.conn_open_uni_stream(conn, &qpack_enc_stream_id, null);
    if (rv != 0) return protocol_error.fromCode(.quic, rv, error.OpenQpackEncStreamFailed);

    rv = ngtcp2.conn_open_uni_stream(conn, &qpack_dec_stream_id, null);
    if (rv != 0) return protocol_error.fromCode(.quic, rv, error.OpenQpackDecStreamFailed);

    rv = nghttp3.conn_bind_qpack_streams(h3, qpack_enc_stream_id, qpack_dec_stream_id);
    if (rv != 0) return protocol_error.fromCode(.http3, rv, error.BindQpackStreamsFailed);
}

pub const RecvStreamDataCallback = *const fn (
    ?*ngtcp2.Connection,
    u32,
    i64,
    u64,
    [*c]const u8,
    usize,
    ?*anyopaque,
    ?*anyopaque,
) callconv(.c) c_int;

pub const StreamCloseCallback = *const fn (
    ?*ngtcp2.Connection,
    u32,
    i64,
    u64,
    ?*anyopaque,
    ?*anyopaque,
) callconv(.c) c_int;

pub const AckedStreamDataOffsetCallback = *const fn (
    ?*ngtcp2.Connection,
    i64,
    u64,
    u64,
    ?*anyopaque,
    ?*anyopaque,
) callconv(.c) c_int;

pub const ExtendMaxStreamDataCallback = *const fn (
    ?*ngtcp2.Connection,
    i64,
    u64,
    ?*anyopaque,
    ?*anyopaque,
) callconv(.c) c_int;

pub fn streamCloseAppErrorCode(flags: u32, app_error_code: u64, clean_code: u64) u64 {
    return if ((flags & ngtcp2.c.NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) != 0)
        app_error_code
    else
        clean_code;
}

pub const NativeProtocol = enum { quic, http3 };

pub fn checkClientExpiryResult(rv: c_int) !void {
    if (rv == 0) return;
    if (rv == ngtcp2.c.NGTCP2_ERR_IDLE_CLOSE) return error.ConnectionIdle;
    return protocol_error.fromCode(.quic, rv, error.QuicExpiryFailed);
}

/// False discards a packet; terminal states must close the client connection.
pub fn checkClientReadResult(rv: c_int) !bool {
    if (rv >= 0) return true;
    if (rv == ngtcp2.c.NGTCP2_ERR_DISCARD_PKT or rv == ngtcp2.c.NGTCP2_ERR_RETRY) return false;
    if (rv == ngtcp2.c.NGTCP2_ERR_DRAINING or rv == ngtcp2.c.NGTCP2_ERR_CLOSING) return error.ConnectionClosed;
    return protocol_error.fromCode(.quic, rv, error.ReadPacketFailed);
}

pub fn checkStreamOperationResult(rv: c_int, protocol: NativeProtocol) !void {
    const stream_not_found: c_int = switch (protocol) {
        .quic => ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND,
        .http3 => nghttp3.c.NGHTTP3_ERR_STREAM_NOT_FOUND,
    };
    if (rv == 0 or rv == stream_not_found) return;
    return protocol_error.fromCode(switch (protocol) {
        .quic => .quic,
        .http3 => .http3,
    }, rv, error.StreamOperationFailed);
}

pub const ServerTransportConfig = struct {
    initial_max_stream_data_bidi_local: u64,
    initial_max_stream_data_bidi_remote: u64,
    initial_max_stream_data_uni: u64,
    initial_max_data: u64,
    initial_max_streams_bidi: u64,
    initial_max_streams_uni: u64,
    max_idle_timeout: u64,
};

pub const ServerConnectionBootstrap = struct {
    ssl: *boringssl.SSL,
    server_scid: ngtcp2.ConnectionID,
    conn: *ngtcp2.Connection,
    conn_ref: ngtcp2.c.ngtcp2_crypto_conn_ref,

    pub fn deinit(self: *const ServerConnectionBootstrap) void {
        ngtcp2.conn_del(self.conn);
        boringssl.SSL_free(self.ssl);
    }
};

pub fn initPathStorage(
    path_storage: *ngtcp2.PathStorage,
    local_addr: *const compat_socket.sockaddr_storage,
    local_len: compat_socket.socklen_t,
    remote_addr: *const compat_socket.sockaddr_storage,
    remote_len: compat_socket.socklen_t,
) !void {
    const local_len_c: ngtcp2.c.socklen_t = std.math.cast(ngtcp2.c.socklen_t, local_len) orelse return error.AddressTooLarge;
    const remote_len_c: ngtcp2.c.socklen_t = std.math.cast(ngtcp2.c.socklen_t, remote_len) orelse return error.AddressTooLarge;
    ngtcp2.path_storage_zero(path_storage);
    ngtcp2.path_storage_init(path_storage, @ptrCast(local_addr), local_len_c, @ptrCast(remote_addr), remote_len_c, null);
}

pub const CidKey = struct {
    hash_value: u64,
    len: u8,
    data: [ngtcp2.c.NGTCP2_MAX_CIDLEN]u8,

    pub fn fromCid(cid: ngtcp2.ConnectionID) CidKey {
        var key: CidKey = .{
            .hash_value = 0,
            .len = @intCast(cid.datalen),
            .data = undefined,
        };
        @memset(&key.data, 0);
        const n: usize = @intCast(cid.datalen);
        if (n > 0) {
            @memcpy(key.data[0..n], cid.data[0..n]);
        }
        key.hash_value = std.hash.Wyhash.hash(0, key.data[0..n]);
        return key;
    }

    pub fn slice(self: *const CidKey) []const u8 {
        return self.data[0..self.len];
    }
};

pub const CidKeyContext = struct {
    pub fn hash(_: CidKeyContext, key: CidKey) u64 {
        return key.hash_value;
    }

    pub fn eql(_: CidKeyContext, a: CidKey, b: CidKey) bool {
        if (a.len != b.len) return false;
        return std.mem.eql(u8, a.slice(), b.slice());
    }
};

// ngtcp2 retains up to eight local CIDs, including retired IDs; Initial DCID needs one more route.
pub const MAX_CONNECTION_IDS: usize = 9;

pub const ConnectionIds = struct {
    keys: [MAX_CONNECTION_IDS]CidKey = undefined,
    len: usize = 0,

    pub fn slice(self: *const ConnectionIds) []const CidKey {
        return self.keys[0..self.len];
    }

    pub fn append(self: *ConnectionIds, key: CidKey) !void {
        if (self.len == self.keys.len) return error.CapacityExceeded;
        self.keys[self.len] = key;
        self.len += 1;
    }

    pub fn remove(self: *ConnectionIds, key: CidKey) void {
        for (self.slice(), 0..) |existing, index| {
            if (!CidKeyContext.eql(.{}, existing, key)) continue;
            self.len -= 1;
            self.keys[index] = self.keys[self.len];
            return;
        }
    }
};

/// Reserve request state before ngtcp2 buffers out-of-order data for an explicitly opened stream.
pub fn streamOpenCallback(comptime ConnectionType: type) *const fn (?*ngtcp2.Connection, i64, ?*anyopaque) callconv(.c) c_int {
    return struct {
        fn f(_: ?*ngtcp2.Connection, stream_id: i64, user_data: ?*anyopaque) callconv(.c) c_int {
            if ((@as(u64, @bitCast(stream_id)) & 3) != 0) return 0;
            const self: *ConnectionType = @ptrCast(@alignCast(user_data.?));
            _ = self.streams.acquire(self, stream_id) catch |err| {
                if (err == error.CapacityExceeded and @hasDecl(ConnectionType, "rejectStreamCapacity")) {
                    self.rejectStreamCapacity(stream_id);
                    return 0;
                }
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            };
            return 0;
        }
    }.f;
}

pub fn getCryptoConnCallback(comptime ConnectionType: type) *const fn ([*c]ngtcp2.c.ngtcp2_crypto_conn_ref) callconv(.c) ?*ngtcp2.Connection {
    return struct {
        fn f(conn_ref: [*c]ngtcp2.c.ngtcp2_crypto_conn_ref) callconv(.c) ?*ngtcp2.Connection {
            if (conn_ref == null or conn_ref.*.user_data == null) return null;
            const self: *ConnectionType = @ptrCast(@alignCast(conn_ref.*.user_data.?));
            return self.conn;
        }
    }.f;
}

pub fn initServerCallbacks(
    comptime ConnectionType: type,
    recv_stream_data_cb: RecvStreamDataCallback,
    stream_close_cb: StreamCloseCallback,
    acked_stream_data_offset_cb: ?AckedStreamDataOffsetCallback,
    extend_max_stream_data_cb: ?ExtendMaxStreamDataCallback,
) ngtcp2.Callbacks {
    var callbacks: ngtcp2.Callbacks = undefined;
    @memset(@as([*]u8, @ptrCast(&callbacks))[0..@sizeOf(ngtcp2.Callbacks)], 0);

    callbacks.recv_client_initial = ngtcp2.c.ngtcp2_crypto_recv_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2.c.ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2.c.ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2.c.ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2.c.ngtcp2_crypto_hp_mask_cb;
    callbacks.stream_open = streamOpenCallback(ConnectionType);
    callbacks.recv_stream_data = recv_stream_data_cb;
    callbacks.acked_stream_data_offset = acked_stream_data_offset_cb;
    callbacks.extend_max_stream_data = extend_max_stream_data_cb;
    callbacks.stream_close = stream_close_cb;
    callbacks.rand = randCallback;
    callbacks.get_new_connection_id2 = getNewConnectionId2Callback(ConnectionType);
    callbacks.remove_connection_id = removeConnectionIdCallback(ConnectionType);
    callbacks.update_key = ngtcp2.c.ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2.c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2.c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data2 = ngtcp2.c.ngtcp2_crypto_get_path_challenge_data2_cb;

    return callbacks;
}

pub fn initServerConnectionBootstrap(
    comptime ConnectionType: type,
    self: *ConnectionType,
    ssl_ctx: *boringssl.SSL_CTX,
    local_addr: compat_socket.sockaddr_storage,
    local_len: compat_socket.socklen_t,
    remote_addr: compat_socket.sockaddr_storage,
    remote_len: compat_socket.socklen_t,
    wire_dcid: ngtcp2.ConnectionID,
    client_scid: ngtcp2.ConnectionID,
    retry: ?ValidatedRetry,
    callbacks: *const ngtcp2.Callbacks,
    memory: *const ngtcp2.c.ngtcp2_mem,
    transport: ServerTransportConfig,
) !ServerConnectionBootstrap {
    const ssl = boringssl.SSL_new(ssl_ctx) orelse return error.SSLNewFailed;
    errdefer boringssl.SSL_free(ssl);
    boringssl.SSL_set_shed_handshake_config(ssl, 1);

    boringssl.SSL_set_accept_state(ssl);
    boringssl.SSL_set_quic_use_legacy_codepoint(ssl, 0);

    var path_storage: ngtcp2.PathStorage = undefined;
    try initPathStorage(&path_storage, &local_addr, local_len, &remote_addr, remote_len);

    var scid_data: [SERVER_CID_BYTES]u8 = undefined;
    compat_random.bytes(scid_data[0..]);
    var server_scid: ngtcp2.ConnectionID = undefined;
    _ = ngtcp2.cid_init(&server_scid, scid_data[0..].ptr, scid_data.len);

    var settings: ngtcp2.Settings = undefined;
    ngtcp2.settings_default(&settings);
    settings.initial_ts = ngtcp2.timestamp();
    settings.log_printf = null;
    if (retry) |validated| {
        settings.token = validated.token.ptr;
        settings.tokenlen = validated.token.len;
        settings.token_type = ngtcp2.c.NGTCP2_TOKEN_TYPE_RETRY;
    }

    var params: ngtcp2.TransportParams = undefined;
    ngtcp2.transport_params_default(&params);
    params.original_dcid_present = 1;
    params.original_dcid = if (retry) |validated| validated.original_dcid else wire_dcid;
    if (retry != null) {
        params.retry_scid_present = 1;
        params.retry_scid = wire_dcid;
    }
    params.initial_max_stream_data_bidi_local = transport.initial_max_stream_data_bidi_local;
    params.initial_max_stream_data_bidi_remote = transport.initial_max_stream_data_bidi_remote;
    params.initial_max_stream_data_uni = transport.initial_max_stream_data_uni;
    params.initial_max_data = transport.initial_max_data;
    params.initial_max_streams_bidi = transport.initial_max_streams_bidi;
    params.initial_max_streams_uni = transport.initial_max_streams_uni;
    params.max_idle_timeout = transport.max_idle_timeout;

    var conn_ptr: ?*ngtcp2.Connection = null;
    const rv = ngtcp2.c.ngtcp2_conn_server_new(&conn_ptr, &client_scid, &server_scid, &path_storage.path, ngtcp2.c.NGTCP2_PROTO_VER_V1, callbacks, &settings, &params, memory, self);
    if (rv != 0) return protocol_error.fromCode(.quic, rv, error.NgtcpConnectionFailed);

    self.conn_ref.get_conn = getCryptoConnCallback(ConnectionType);
    self.conn_ref.user_data = self;
    _ = boringssl.SSL_set_app_data(ssl, &self.conn_ref);
    ngtcp2.c.ngtcp2_conn_set_tls_native_handle(conn_ptr.?, ssl);

    return .{ .ssl = ssl, .server_scid = server_scid, .conn = conn_ptr.?, .conn_ref = self.conn_ref };
}

pub fn randCallback(dest: [*c]u8, destlen: usize, ctx: [*c]const ngtcp2.c.ngtcp2_rand_ctx) callconv(.c) void {
    _ = ctx;
    compat_random.bytes(dest[0..destlen]);
}

pub fn getNewConnectionId2Callback(comptime ConnectionType: type) *const fn (?*ngtcp2.Connection, [*c]ngtcp2.ConnectionID, [*c]ngtcp2.c.ngtcp2_stateless_reset_token, usize, ?*anyopaque) callconv(.c) c_int {
    return struct {
        fn f(conn: ?*ngtcp2.Connection, cid: [*c]ngtcp2.ConnectionID, token: [*c]ngtcp2.c.ngtcp2_stateless_reset_token, cidlen: usize, user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            const self: *ConnectionType = @ptrCast(@alignCast(user_data.?));

            var data: [32]u8 = undefined;
            compat_random.bytes(data[0..cidlen]);
            _ = ngtcp2.cid_init(cid, data[0..cidlen].ptr, cidlen);
            compat_random.bytes(token.*.data[0..]);

            const key = CidKey.fromCid(cid.*);
            self.routes.add(self.route, key) catch return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            return 0;
        }
    }.f;
}

pub fn removeConnectionIdCallback(comptime ConnectionType: type) *const fn (?*ngtcp2.Connection, [*c]const ngtcp2.ConnectionID, ?*anyopaque) callconv(.c) c_int {
    return struct {
        fn f(conn: ?*ngtcp2.Connection, cid: [*c]const ngtcp2.ConnectionID, user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            const self: *ConnectionType = @ptrCast(@alignCast(user_data.?));
            const key = CidKey.fromCid(cid.*);
            self.routes.remove(self.route, key);
            return 0;
        }
    }.f;
}

pub fn transportCloseError(conn: *ngtcp2.Connection, code: isize) ngtcp2.c.ngtcp2_ccerr {
    var value: ngtcp2.c.ngtcp2_ccerr = undefined;
    if (code == ngtcp2.c.NGTCP2_ERR_CRYPTO) {
        ngtcp2.c.ngtcp2_ccerr_set_tls_alert(&value, ngtcp2.c.ngtcp2_conn_get_tls_alert2(conn), null, 0);
    } else ngtcp2.c.ngtcp2_ccerr_set_liberr(&value, @intCast(code), null, 0);
    return value;
}

pub fn handleConnectionExpiry(self: anytype, scope: []const u8, protocol_label: []const u8, ts: ngtcp2.c.ngtcp2_tstamp) !void {
    if (self.closed) return;
    const expiry = ngtcp2.c.ngtcp2_conn_get_expiry2(self.conn);
    if (expiry <= ts) {
        const rv = ngtcp2.c.ngtcp2_conn_handle_expiry(self.conn, ts);
        if (rv == ngtcp2.c.NGTCP2_ERR_IDLE_CLOSE) {
            logger.debug(scope, "连接空闲超时: protocol={s} action=close_connection", .{protocol_label});
            self.markClosed();
            return;
        }
        if (rv != 0) {
            self.close_error = self.close_error orelse transportCloseError(self.conn, rv);
            return protocol_error.fromCode(.quic, rv, error.QuicExpiryFailed);
        }
    }
}

/// One generated datagram owned by its connection until socket delivery succeeds.
pub const PendingPacket = struct {
    data: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined,
    len: usize = 0,
    remote: compat_socket.sockaddr_storage = undefined,
    remote_len: compat_socket.socklen_t = 0,

    pub fn hasPending(self: *const PendingPacket) bool {
        return self.len != 0;
    }

    pub fn store(self: *PendingPacket, path: *const ngtcp2.Path, packet: []const u8) !void {
        std.debug.assert(!self.hasPending());
        if (packet.len == 0 or packet.len > self.data.len) return error.InvalidPacketSize;
        const remote = try ngtcp2.addressBytes(&path.remote);
        @memset(std.mem.asBytes(&self.remote), 0);
        @memcpy(std.mem.asBytes(&self.remote)[0..remote.len], remote);
        @memcpy(self.data[0..packet.len], packet);
        self.remote_len = @intCast(remote.len);
        self.len = packet.len;
    }

    pub fn send(self: *PendingPacket, sender: anytype, route: anytype) !bool {
        if (!self.hasPending()) return true;
        if (!try sender.send(route, &self.remote, self.remote_len, self.data[0..self.len])) return false;
        self.len = 0;
        return true;
    }
};

pub const SEND_PACKET_BUDGET: usize = 64;

/// Retry the saved datagram before asking ngtcp2 to generate another packet.
pub fn flushBlockedPacket(self: anytype, remaining: *usize) !bool {
    if (!self.pending_packet.hasPending()) return true;
    std.debug.assert(remaining.* != 0);
    remaining.* -= 1;
    if (!try self.pending_packet.send(self.sender, self.route)) return false;
    ngtcp2.conn_update_pkt_tx_time(self.conn, ngtcp2.timestamp());
    return true;
}

pub fn flushPacketsOnly(self: anytype, scope: []const u8, protocol_label: []const u8, remaining: *usize) !usize {
    if (self.closed or self.pending_packet.hasPending()) return 0;
    var buf: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;
    var sent_packets: usize = 0;
    while (remaining.* != 0) {
        var path = self.path_storage.path;
        var pi: ngtcp2.PacketInfo = undefined;
        @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);
        const ts = ngtcp2.timestamp();

        try handleConnectionExpiry(self, scope, protocol_label, ts);
        if (self.closed) break;

        const nwrite = ngtcp2.conn_write_pkt(self.conn, &path, &pi, &buf, buf.len, ts);
        if (nwrite == 0) {
            break;
        }
        if (nwrite < 0) {
            if (nwrite == ngtcp2.c.NGTCP2_ERR_NOBUF) break;
            self.close_error = self.close_error orelse transportCloseError(self.conn, nwrite);
            return protocol_error.fromCode(.quic, nwrite, error.WritePacketFailed);
        }

        const packet = buf[0..@intCast(nwrite)];
        if (!try sendPacket(self, &path, packet, ts, remaining)) break;
        sent_packets += 1;
    }
    return sent_packets;
}

pub fn sendPacket(self: anytype, path: *const ngtcp2.Path, packet: []const u8, ts: ngtcp2.c.ngtcp2_tstamp, remaining: *usize) !bool {
    std.debug.assert(!self.pending_packet.hasPending() and remaining.* != 0);
    remaining.* -= 1;
    var remote = std.mem.zeroes(compat_socket.sockaddr_storage);
    const address_bytes = try ngtcp2.addressBytes(&path.remote);
    @memcpy(std.mem.asBytes(&remote)[0..address_bytes.len], address_bytes);
    if (!try self.sender.send(self.route, &remote, @intCast(address_bytes.len), packet)) {
        try self.pending_packet.store(path, packet);
        ngtcp2.conn_update_pkt_tx_time(self.conn, ts);
        return false;
    }
    ngtcp2.conn_update_pkt_tx_time(self.conn, ts);
    return true;
}

pub fn ngtcp2StrError(code: c_int) []const u8 {
    return std.mem.span(ngtcp2.c.ngtcp2_strerror(code));
}

fn retryOwnerSecret(secret: *const [32]u8, owner: u32) [32]u8 {
    var header: [4]u8 = undefined;
    std.mem.writeInt(u32, &header, owner, .big);
    var mac = std.crypto.auth.hmac.sha2.HmacSha256.init(secret);
    mac.update("wizdns:listener:retry:owner");
    mac.update(&header);
    var derived: [32]u8 = undefined;
    mac.final(&derived);
    return derived;
}

/// The owner header selects a key; routing may use it only after token authentication.
pub fn generateRetryToken(secret: *const [32]u8, owner: u32, out: *[MAX_RETRY_TOKEN_BYTES]u8, peer: *const compat_socket.sockaddr_storage, peer_len: compat_socket.socklen_t, version: u32, retry_scid: ngtcp2.ConnectionID, original_dcid: ngtcp2.ConnectionID, ts: u64) !usize {
    const derived = retryOwnerSecret(secret, owner);
    std.mem.writeInt(u32, out[0..4], owner, .big);
    const n = ngtcp2.c.ngtcp2_crypto_generate_retry_token2(out[4..].ptr, &derived, derived.len, version, @ptrCast(peer), @intCast(peer_len), &retry_scid, &original_dcid, ts);
    if (n < 0) return error.RetryTokenGenerationFailed;
    return 4 + @as(usize, @intCast(n));
}

/// On success, the full wire token remains borrowed through connection creation.
pub fn verifyRetryToken(secret: *const [32]u8, owner_count: usize, token: []const u8, peer: *const compat_socket.sockaddr_storage, peer_len: compat_socket.socklen_t, version: u32, dcid: ngtcp2.ConnectionID, ts: u64) !ValidatedRetry {
    if (token.len < 4 or token.len > MAX_RETRY_TOKEN_BYTES) return error.InvalidRetryToken;
    const owner = std.mem.readInt(u32, token[0..4], .big);
    if (owner >= owner_count) return error.InvalidRetryToken;
    const derived = retryOwnerSecret(secret, owner);
    var original_dcid: ngtcp2.ConnectionID = undefined;
    const rv = ngtcp2.c.ngtcp2_crypto_verify_retry_token2(&original_dcid, token[4..].ptr, token.len - 4, &derived, derived.len, version, @ptrCast(peer), @intCast(peer_len), &dcid, RETRY_TOKEN_LIFETIME_NS, ts);
    if (rv != 0) return error.InvalidRetryToken;
    return .{ .token = token, .original_dcid = original_dcid, .owner = owner };
}

pub fn writeRetry(secret: *const [32]u8, owner: u32, out: []u8, remote_addr: *const compat_socket.sockaddr_storage, remote_len: compat_socket.socklen_t, version: u32, client_scid: ngtcp2.ConnectionID, client_dcid: ngtcp2.ConnectionID) ![]const u8 {
    var server_scid_data: [SERVER_CID_BYTES]u8 = undefined;
    compat_random.bytes(server_scid_data[0..]);
    var server_scid: ngtcp2.ConnectionID = undefined;
    _ = ngtcp2.cid_init(&server_scid, server_scid_data[0..].ptr, server_scid_data.len);

    var token: [MAX_RETRY_TOKEN_BYTES]u8 = undefined;
    const token_len = generateRetryToken(secret, owner, &token, remote_addr, remote_len, version, server_scid, client_dcid, ngtcp2.timestamp()) catch return error.RetryTokenGenerationFailed;

    const nwrite = ngtcp2.c.ngtcp2_crypto_write_retry(out.ptr, out.len, version, &client_scid, &server_scid, &client_dcid, &token, token_len);
    if (nwrite < 0) return error.RetryPacketFailed;
    return out[0..@intCast(nwrite)];
}

pub fn writeVersionNegotiation(out: []u8, client_scid: []const u8, client_dcid: []const u8) ![]const u8 {
    var sv: [1]u32 = .{ngtcp2.c.NGTCP2_PROTO_VER_V1};
    var rand_buf: [1]u8 = undefined;
    compat_random.bytes(rand_buf[0..]);
    const nwrite = ngtcp2.c.ngtcp2_pkt_write_version_negotiation(out.ptr, out.len, rand_buf[0], client_scid.ptr, client_scid.len, client_dcid.ptr, client_dcid.len, &sv, sv.len);
    if (nwrite < 0) return error.VersionNegotiationPacketFailed;
    return out[0..@intCast(nwrite)];
}

pub fn makeServerSslCtxBase(allocator: std.mem.Allocator, tls_cfg: listener_tls.ListenerTlsInput) !*boringssl.SSL_CTX {
    const method = boringssl.TLS_server_method();
    const ctx = boringssl.SSL_CTX_new(method) orelse return error.SSLContextFailed;
    errdefer boringssl.SSL_CTX_free(ctx);
    _ = boringssl.SSL_CTX_set_session_cache_mode(ctx, boringssl.SSL_SESS_CACHE_OFF);

    const rv = ngtcp2.c.ngtcp2_crypto_boringssl_configure_server_context(@ptrCast(ctx));
    if (rv != 0) return error.ConfigureFailed;

    const transport_tls = try listener_tls.buildServerTransportTlsConfig(tls_cfg, null, .tls_1_3);

    // QUIC mandates TLS 1.3 (RFC 9001); always enforce TLS 1.3 as minimum protocol version.
    if (boringssl.SSL_CTX_set_min_proto_version(ctx, boringssl.TLS1_3_VERSION) != 1) {
        return error.SSLSetMinVersionFailed;
    }

    try configure_tls_context_security(allocator, ctx, transport_tls);

    return ctx;
}
