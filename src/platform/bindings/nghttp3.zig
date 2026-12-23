// FFI bindings for nghttp3 - HTTP/3 protocol implementation.

// C declarations are generated from the installed dependency headers.
pub const c = @import("c_nghttp3");

// Re-export commonly used types and functions
pub const Connection = c.nghttp3_conn;
pub const ConnectionCallbacks = c.nghttp3_callbacks;
pub const ConnectionSettings = c.nghttp3_settings;
pub const Vec = c.nghttp3_vec;
pub const Nv = c.nghttp3_nv;
pub const DataReader = c.nghttp3_data_reader;

pub const DATA_FLAG_EOF = c.NGHTTP3_DATA_FLAG_EOF;

// Header flags
pub const NV_FLAG_NONE = c.NGHTTP3_NV_FLAG_NONE;
pub const NV_FLAG_NEVER_INDEX = c.NGHTTP3_NV_FLAG_NEVER_INDEX;
pub const NV_FLAG_NO_COPY_NAME = c.NGHTTP3_NV_FLAG_NO_COPY_NAME;
pub const NV_FLAG_NO_COPY_VALUE = c.NGHTTP3_NV_FLAG_NO_COPY_VALUE;

// Function wrappers
pub fn conn_client_new(
    pconn: [*c]?*Connection,
    callbacks: *const ConnectionCallbacks,
    settings: *const ConnectionSettings,
    mem: ?*const c.nghttp3_mem,
    user_data: ?*anyopaque,
) c_int {
    return c.nghttp3_conn_client_new(pconn, callbacks, settings, mem, user_data);
}

pub fn conn_del(conn: *Connection) void {
    c.nghttp3_conn_del(conn);
}

pub fn conn_bind_control_stream(conn: *Connection, stream_id: i64) c_int {
    return c.nghttp3_conn_bind_control_stream(conn, stream_id);
}

pub fn conn_bind_qpack_streams(conn: *Connection, qenc_stream_id: i64, qdec_stream_id: i64) c_int {
    return c.nghttp3_conn_bind_qpack_streams(conn, qenc_stream_id, qdec_stream_id);
}

pub fn conn_read_stream2(
    conn: *Connection,
    stream_id: i64,
    src: [*]const u8,
    srclen: usize,
    fin: c_int,
    ts: c.nghttp3_tstamp,
) isize {
    return c.nghttp3_conn_read_stream2(conn, stream_id, src, srclen, fin, ts);
}

pub fn conn_writev_stream(
    conn: *Connection,
    pstream_id: *i64,
    pfin: *c_int,
    vec: [*]c.nghttp3_vec,
    veccnt: usize,
) isize {
    return c.nghttp3_conn_writev_stream(conn, pstream_id, pfin, vec, veccnt);
}

pub fn conn_add_write_offset(conn: *Connection, stream_id: i64, n: usize) c_int {
    return c.nghttp3_conn_add_write_offset(conn, stream_id, n);
}

pub fn conn_add_ack_offset(conn: *Connection, stream_id: i64, n: u64) c_int {
    return c.nghttp3_conn_add_ack_offset(conn, stream_id, n);
}

pub fn conn_block_stream(conn: *Connection, stream_id: i64) void {
    c.nghttp3_conn_block_stream(conn, stream_id);
}

pub fn conn_unblock_stream(conn: *Connection, stream_id: i64) c_int {
    return c.nghttp3_conn_unblock_stream(conn, stream_id);
}

pub fn conn_submit_request(
    conn: *Connection,
    stream_id: i64,
    nva: [*]const Nv,
    nvlen: usize,
    dr: ?*const DataReader,
    stream_user_data: ?*anyopaque,
) c_int {
    return c.nghttp3_conn_submit_request(conn, stream_id, nva, nvlen, dr, stream_user_data);
}

pub fn conn_submit_response(
    conn: *Connection,
    stream_id: i64,
    nva: [*]const Nv,
    nvlen: usize,
    dr: ?*const DataReader,
) c_int {
    return c.nghttp3_conn_submit_response(conn, stream_id, nva, nvlen, dr);
}

pub fn conn_close_stream(conn: *Connection, stream_id: i64, app_error_code: u64) c_int {
    return c.nghttp3_conn_close_stream2(
        conn,
        c.NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET | c.NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET,
        stream_id,
        app_error_code,
        app_error_code,
    );
}

pub fn conn_shutdown_stream_read(conn: *Connection, stream_id: i64) c_int {
    return c.nghttp3_conn_shutdown_stream_read(conn, stream_id);
}

pub fn conn_shutdown_stream_write(conn: *Connection, stream_id: i64) void {
    c.nghttp3_conn_shutdown_stream_write(conn, stream_id);
}

pub fn conn_set_max_client_streams_bidi(conn: *Connection, max_streams: u64) void {
    c.nghttp3_conn_set_max_client_streams_bidi(conn, max_streams);
}

pub fn conn_set_stream_user_data(conn: *Connection, stream_id: i64, stream_user_data: ?*anyopaque) c_int {
    return c.nghttp3_conn_set_stream_user_data(conn, stream_id, stream_user_data);
}

pub fn settings_default(settings: *ConnectionSettings) void {
    c.nghttp3_settings_default(settings);
}

/// Borrows both slices; NO_COPY flags require them to outlive the submitted header block.
pub fn make_nv(name: []const u8, value: []const u8, flags: u8) Nv {
    return c.nghttp3_nv{
        .name = name.ptr,
        .value = value.ptr,
        .namelen = name.len,
        .valuelen = value.len,
        .flags = flags,
    };
}

pub fn strerror(liberr: c_int) [*:0]const u8 {
    return c.nghttp3_strerror(liberr);
}

pub fn err_infer_quic_app_error_code(liberr: c_int) u64 {
    return c.nghttp3_err_infer_quic_app_error_code(liberr);
}
