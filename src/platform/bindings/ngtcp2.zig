// FFI bindings for ngtcp2 - QUIC protocol implementation.

const std = @import("std");
const platform = @import("../mod.zig");

// C declarations are generated from the installed dependency headers.
pub const c = @import("c_ngtcp2");

// Re-export commonly used types and functions
pub const Connection = c.ngtcp2_conn;
pub const Settings = c.ngtcp2_settings;
pub const Path = c.ngtcp2_path;
pub const PathStorage = c.ngtcp2_path_storage;
pub const PacketInfo = c.ngtcp2_pkt_info;
pub const ConnectionID = c.ngtcp2_cid;
pub const TransportParams = c.ngtcp2_transport_params;
pub const Callbacks = c.ngtcp2_callbacks;
pub const CryptoLevel = c.ngtcp2_encryption_level;
pub const Vec = c.ngtcp2_vec;

pub const CRYPTO_LEVEL_APPLICATION = c.NGTCP2_ENCRYPTION_LEVEL_1RTT;

// Constants
pub const MAX_PKTLEN_IPV4 = 1252;

// Function wrappers
pub fn settings_default(settings: *Settings) void {
    c.ngtcp2_settings_default(settings);
}

pub fn transport_params_default(params: *TransportParams) void {
    c.ngtcp2_transport_params_default(params);
}

pub fn conn_client_new(
    pconn: [*c]?*Connection,
    dcid: *const ConnectionID,
    scid: *const ConnectionID,
    path: *const Path,
    version: u32,
    callbacks: *const Callbacks,
    settings: *const Settings,
    params: *const TransportParams,
    mem: ?*const c.ngtcp2_mem,
    user_data: ?*anyopaque,
) c_int {
    return c.ngtcp2_conn_client_new(pconn, dcid, scid, path, version, callbacks, settings, params, mem, user_data);
}

pub fn conn_del(conn: *Connection) void {
    c.ngtcp2_conn_del(conn);
}

pub fn conn_read_pkt(
    conn: *Connection,
    path: *const Path,
    pi: *const PacketInfo,
    pkt: [*]const u8,
    pktlen: usize,
    ts: u64,
) c_int {
    return c.ngtcp2_conn_read_pkt(conn, path, pi, pkt, pktlen, ts);
}

pub fn conn_write_pkt(
    conn: *Connection,
    path: *Path,
    pi: *PacketInfo,
    dest: [*]u8,
    destlen: usize,
    ts: u64,
) isize {
    return c.ngtcp2_conn_write_pkt(conn, path, pi, dest, destlen, ts);
}

pub fn conn_writev_stream(
    conn: *Connection,
    path: *Path,
    pi: *PacketInfo,
    dest: [*]u8,
    destlen: usize,
    pdatalen: ?*isize,
    flags: u32,
    stream_id: i64,
    datav: [*]const Vec,
    datavcnt: usize,
    ts: u64,
) isize {
    return c.ngtcp2_conn_writev_stream(conn, path, pi, dest, destlen, pdatalen, flags, stream_id, datav, datavcnt, ts);
}

pub fn conn_open_bidi_stream(conn: *Connection, pstream_id: *i64, stream_user_data: ?*anyopaque) c_int {
    return c.ngtcp2_conn_open_bidi_stream(conn, pstream_id, stream_user_data);
}

pub fn conn_open_uni_stream(conn: *Connection, pstream_id: *i64, stream_user_data: ?*anyopaque) c_int {
    return c.ngtcp2_conn_open_uni_stream(conn, pstream_id, stream_user_data);
}

pub fn conn_set_stream_user_data(conn: *Connection, stream_id: i64, stream_user_data: ?*anyopaque) c_int {
    return c.ngtcp2_conn_set_stream_user_data(conn, stream_id, stream_user_data);
}

pub fn conn_get_stream_user_data(conn: *Connection, stream_id: i64) ?*anyopaque {
    return c.ngtcp2_conn_get_stream_user_data(conn, stream_id);
}

pub fn conn_shutdown_stream_write(conn: *Connection, flags: u32, stream_id: i64, app_error_code: u64) c_int {
    return c.ngtcp2_conn_shutdown_stream_write(conn, flags, stream_id, app_error_code);
}

pub fn conn_shutdown_stream_read(conn: *Connection, flags: u32, stream_id: i64, app_error_code: u64) c_int {
    return c.ngtcp2_conn_shutdown_stream_read(conn, flags, stream_id, app_error_code);
}

pub fn conn_update_pkt_tx_time(conn: *Connection, ts: u64) void {
    c.ngtcp2_conn_update_pkt_tx_time(conn, ts);
}

pub fn conn_get_streams_bidi_left(conn: *Connection) u64 {
    return c.ngtcp2_conn_get_streams_bidi_left(conn);
}

pub fn conn_get_handshake_completed(conn: *Connection) bool {
    return c.ngtcp2_conn_get_handshake_completed(conn) != 0;
}

// Get timestamp in nanoseconds
pub fn timestamp() u64 {
    // 统一复用 platform.compat.time 的单调时钟实现，避免重复逻辑。
    return platform.compat.time.monotonicNs();
}

pub fn cid_init(cid: *ConnectionID, data: [*]const u8, datalen: usize) void {
    c.ngtcp2_cid_init(cid, data, datalen);
}

pub fn path_storage_init(ps: *PathStorage, local_addr: ?*const c.struct_sockaddr, local_addrlen: c.socklen_t, remote_addr: ?*const c.struct_sockaddr, remote_addrlen: c.socklen_t, user_data: ?*anyopaque) void {
    c.ngtcp2_path_storage_init(ps, local_addr, local_addrlen, remote_addr, remote_addrlen, user_data);
}

pub fn path_storage_zero(ps: *PathStorage) void {
    c.ngtcp2_path_storage_zero(ps);
}

/// Native socklen_t is signed on Windows; return a checked borrowed byte view.
pub fn addressBytes(address: *const c.ngtcp2_addr) error{InvalidAddress}![]const u8 {
    const length = std.math.cast(usize, address.addrlen) orelse return error.InvalidAddress;
    if (address.addr == null or length == 0 or length > @sizeOf(platform.compat.socket.sockaddr_storage)) return error.InvalidAddress;
    return @as([*]const u8, @ptrCast(address.addr))[0..length];
}
