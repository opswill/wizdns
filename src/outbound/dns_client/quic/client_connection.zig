// QUIC client connection lifecycle and idle timeout management.

const std = @import("std");
const platform = @import("../../../platform/mod.zig");
const reuse_limits = @import("../reuse_limits.zig");

const compat_time = platform.compat.time;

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
