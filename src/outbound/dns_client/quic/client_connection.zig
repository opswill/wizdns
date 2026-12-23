// Shared QUIC client setup, polling and connection lifetime.

const std = @import("std");
const platform = @import("../../../platform/mod.zig");
const reuse_limits = @import("../reuse_limits.zig");

const async_driver = @import("../async_driver.zig");
const quic_runtime = @import("../../../transport/quic/runtime.zig");
const compat_time = platform.compat.time;
const ngtcp2 = platform.bindings.quic;
const compat_random = platform.compat.random;

pub const CID_BYTES: usize = 18;
pub const RECV_BUFFER_BYTES: usize = std.math.maxInt(u16);

pub fn closeConnection(client: anytype) void {
    if (client.conn) |conn| {
        conn.deinit();
        client.conn = null;
    }
}

pub fn idleExpired(client: anytype, now_ns: u64) bool {
    if (client.conn == null) return true;
    if (client.pending_streams.len != 0 or client.active_streams.len != 0) return false;
    return now_ns >= client.last_used_ns +| reuse_limits.IDLE_TIMEOUT_NS;
}

pub fn closeIdleConnectionIfQuiescent(client: anytype, now_ns: u64) bool {
    if (client.pending_streams.len != 0 or client.active_streams.len != 0 or client.ready_streams.len != 0) return false;
    if (client.last_used_ns != 0 and now_ns -| client.last_used_ns < reuse_limits.IDLE_TIMEOUT_NS) return false;
    closeConnection(client);
    client.last_used_ns = 0;
    return true;
}

pub fn quiescentCloseDeadlineNs(client: anytype) ?u64 {
    if (client.conn == null) return null;
    if (client.pending_streams.len != 0 or client.active_streams.len != 0 or client.ready_streams.len != 0) return null;
    if (client.last_used_ns == 0) return 0;
    return client.last_used_ns +| reuse_limits.IDLE_TIMEOUT_NS;
}

pub fn ensureConnected(comptime Connection: type, client: anytype, now_ns: u64) !void {
    if (client.conn != null and !idleExpired(client, now_ns)) return;

    closeConnection(client);
    client.tls_session_cache.attach(client.ssl_ctx);

    var conn = try Connection.init(
        client,
        client.allocator,
        client.ssl_ctx,
        client.address,
        client.config.tls_config,
        client.config.proxy,
        client.proxy_address,
        client.config.timeout_ms,
    );
    errdefer conn.deinit();

    client.tls_session_cache.applyTo(conn.ssl);

    client.conn = conn;
    client.last_used_ns = compat_time.monotonicNs();
}

pub fn clientCallbacks() ngtcp2.Callbacks {
    var callbacks = std.mem.zeroes(ngtcp2.Callbacks);
    callbacks.recv_crypto_data = ngtcp2.c.ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2.c.ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2.c.ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2.c.ngtcp2_crypto_hp_mask_cb;
    callbacks.rand = quic_runtime.randCallback;
    callbacks.get_new_connection_id2 = getNewConnectionId2Callback;
    callbacks.update_key = ngtcp2.c.ngtcp2_crypto_update_key_cb;
    callbacks.recv_retry = ngtcp2.c.ngtcp2_crypto_recv_retry_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2.c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2.c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data2 = ngtcp2.c.ngtcp2_crypto_get_path_challenge_data2_cb;
    return callbacks;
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

fn randomCid() ngtcp2.ConnectionID {
    var bytes: [CID_BYTES]u8 = undefined;
    compat_random.bytes(&bytes);
    var cid: ngtcp2.ConnectionID = undefined;
    _ = ngtcp2.cid_init(&cid, &bytes, bytes.len);
    return cid;
}

pub fn createNative(conn: anytype, callbacks: *const ngtcp2.Callbacks, params: *const ngtcp2.TransportParams) !*ngtcp2.Connection {
    var settings: ngtcp2.Settings = undefined;
    ngtcp2.settings_default(&settings);
    settings.initial_ts = ngtcp2.timestamp();
    settings.log_printf = null;

    const scid = randomCid();
    const dcid = randomCid();
    var native: ?*ngtcp2.Connection = null;
    const rv = ngtcp2.conn_client_new(
        &native,
        &dcid,
        &scid,
        &conn.path_storage.path,
        ngtcp2.c.NGTCP2_PROTO_VER_V1,
        callbacks,
        &settings,
        params,
        &conn.owner.objects.quic_memory.api,
        conn,
    );
    if (rv != 0) return platform.bindings.protocol_error.fromCode(.quic, rv, error.NgtcpConnectionFailed);
    ngtcp2.c.ngtcp2_conn_set_tls_native_handle(native.?, conn.ssl);
    return native.?;
}

pub fn nextDeadlineNs(conn: anytype, native: *ngtcp2.Connection, stream_deadline: ?u64) ?u64 {
    var nearest = stream_deadline;
    if (!conn.handshake_complete and (nearest == null or conn.handshake_deadline_ns < nearest.?)) {
        nearest = conn.handshake_deadline_ns;
    }
    // QUIC timers start driving only after SOCKS5 negotiation finishes.
    if (conn.proxy_assoc) |*assoc| {
        if (assoc.setup != null) {
            if (assoc.setup_deadline_ns) |deadline| {
                if (nearest == null or deadline < nearest.?) nearest = deadline;
            }
            return nearest;
        }
    }
    const expiry = ngtcp2.c.ngtcp2_conn_get_expiry2(native);
    if (expiry != std.math.maxInt(u64) and (nearest == null or expiry < nearest.?)) return expiry;
    return nearest;
}

pub fn pollFd(conn: anytype, stream_writable: bool) async_driver.DriverFd {
    if (conn.proxy_assoc) |*assoc| {
        if (assoc.setup) |*setup| return .{
            .fd = assoc.control_fd,
            .interest = .{ .read = setup.waitFor() == .read, .write = setup.waitFor() == .write },
        };
    }
    return .{
        .fd = conn.socket,
        .read_watch_fd = if (conn.proxy_assoc) |*assoc| assoc.control_fd else null,
        .interest = .{ .read = true, .write = conn.pending_packet.len != 0 or stream_writable },
    };
}
