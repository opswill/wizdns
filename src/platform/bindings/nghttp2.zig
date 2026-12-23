// nghttp2 C bindings generated via translate-c for inbound and outbound HTTP/2 sessions.

pub const c = @import("c_nghttp2");

pub const NGHTTP2_CLIENT_CONNECTION_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const NGHTTP2_CLIENT_CONNECTION_PREFACE_LEN = c.NGHTTP2_CLIENT_CONNECTION_PREFACE_LEN;

// Error codes
pub const NGHTTP2_ERR_NOMEM = c.NGHTTP2_ERR_NOMEM;
pub const NGHTTP2_ERR_STREAM_CLOSED = c.NGHTTP2_ERR_STREAM_CLOSED;
pub const NGHTTP2_ERR_INVALID_STREAM_ID = c.NGHTTP2_ERR_INVALID_STREAM_ID;
pub const NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE = c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
pub const NGHTTP2_ERR_CALLBACK_FAILURE = c.NGHTTP2_ERR_CALLBACK_FAILURE;

// Flags
pub const NGHTTP2_FLAG_NONE: u8 = @intCast(c.NGHTTP2_FLAG_NONE);
pub const NGHTTP2_FLAG_END_STREAM: u8 = @intCast(c.NGHTTP2_FLAG_END_STREAM);
pub const NGHTTP2_FLAG_ACK: u8 = @intCast(c.NGHTTP2_FLAG_ACK);

// Frame types
pub const NGHTTP2_SETTINGS: u8 = @intCast(c.NGHTTP2_SETTINGS);

// Data flags
pub const NGHTTP2_DATA_FLAG_EOF: u32 = @intCast(c.NGHTTP2_DATA_FLAG_EOF);

// NV flags
pub const NGHTTP2_NV_FLAG_NO_INDEX: u8 = @intCast(c.NGHTTP2_NV_FLAG_NO_INDEX);
pub const NGHTTP2_NV_FLAG_NO_COPY_NAME: u8 = @intCast(c.NGHTTP2_NV_FLAG_NO_COPY_NAME);
pub const NGHTTP2_NV_FLAG_NO_COPY_VALUE: u8 = @intCast(c.NGHTTP2_NV_FLAG_NO_COPY_VALUE);

// HTTP/2 error and settings IDs.
pub const NGHTTP2_NO_ERROR: u32 = @intCast(c.NGHTTP2_NO_ERROR);
pub const NGHTTP2_REFUSED_STREAM: u32 = @intCast(c.NGHTTP2_REFUSED_STREAM);
pub const NGHTTP2_SETTINGS_HEADER_TABLE_SIZE: i32 = @intCast(c.NGHTTP2_SETTINGS_HEADER_TABLE_SIZE);
pub const NGHTTP2_SETTINGS_ENABLE_PUSH: i32 = @intCast(c.NGHTTP2_SETTINGS_ENABLE_PUSH);
pub const NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS: i32 = @intCast(c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
pub const NGHTTP2_INITIAL_MAX_CONCURRENT_STREAMS: u32 = @intCast(c.NGHTTP2_INITIAL_MAX_CONCURRENT_STREAMS);

// HEADERS frame categories.
pub const NGHTTP2_HCAT_REQUEST: c_int = @intCast(c.NGHTTP2_HCAT_REQUEST);
pub const NGHTTP2_HCAT_RESPONSE: c_int = @intCast(c.NGHTTP2_HCAT_RESPONSE);
pub const NGHTTP2_HCAT_PUSH_RESPONSE: c_int = @intCast(c.NGHTTP2_HCAT_PUSH_RESPONSE);
pub const NGHTTP2_HCAT_HEADERS: c_int = @intCast(c.NGHTTP2_HCAT_HEADERS);

// Types from generated C declarations
pub const nghttp2_session = c.nghttp2_session;
pub const nghttp2_option = c.nghttp2_option;
pub const nghttp2_session_callbacks = c.nghttp2_session_callbacks;
pub const nghttp2_ssize = c.nghttp2_ssize;
pub const nghttp2_settings_entry = c.nghttp2_settings_entry;
pub const nghttp2_frame_hd = c.nghttp2_frame_hd;
pub const nghttp2_priority_spec = c.nghttp2_priority_spec;
pub const nghttp2_headers = c.nghttp2_headers;
pub const nghttp2_nv = c.nghttp2_nv;
pub const nghttp2_data_source = c.nghttp2_data_source;
pub const nghttp2_data_provider2 = c.nghttp2_data_provider2;
pub const nghttp2_data_source_read_callback2 = c.nghttp2_data_source_read_callback2;
pub const nghttp2_rand_callback = c.nghttp2_rand_callback;

pub const nghttp2_on_frame_recv_callback = ?*const fn (
    session: ?*nghttp2_session,
    frame: ?*const anyopaque,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp2_on_data_chunk_recv_callback = ?*const fn (
    session: ?*nghttp2_session,
    flags: u8,
    stream_id: i32,
    data: [*]const u8,
    len: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp2_on_stream_close_callback = ?*const fn (
    session: ?*nghttp2_session,
    stream_id: i32,
    error_code: u32,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp2_on_begin_headers_callback = ?*const fn (
    session: ?*nghttp2_session,
    frame: ?*const anyopaque,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp2_on_header_callback = ?*const fn (
    session: ?*nghttp2_session,
    frame: ?*const anyopaque,
    name: [*]const u8,
    namelen: usize,
    value: [*]const u8,
    valuelen: usize,
    flags: u8,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

// Session callback functions
pub fn nghttp2_session_callbacks_new(callbacks_ptr: *?*nghttp2_session_callbacks) c_int {
    return c.nghttp2_session_callbacks_new(callbacks_ptr);
}

pub fn nghttp2_session_callbacks_del(callbacks: ?*nghttp2_session_callbacks) void {
    c.nghttp2_session_callbacks_del(callbacks);
}

pub fn nghttp2_session_callbacks_set_on_frame_recv_callback(
    cbs: ?*nghttp2_session_callbacks,
    on_frame_recv_callback: nghttp2_on_frame_recv_callback,
) void {
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, @ptrCast(on_frame_recv_callback));
}

pub fn nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
    cbs: ?*nghttp2_session_callbacks,
    on_data_chunk_recv_callback: nghttp2_on_data_chunk_recv_callback,
) void {
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, @ptrCast(on_data_chunk_recv_callback));
}

pub fn nghttp2_session_callbacks_set_on_stream_close_callback(
    cbs: ?*nghttp2_session_callbacks,
    on_stream_close_callback: nghttp2_on_stream_close_callback,
) void {
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cbs, @ptrCast(on_stream_close_callback));
}

pub fn nghttp2_session_callbacks_set_on_header_callback(
    cbs: ?*nghttp2_session_callbacks,
    on_header_callback: nghttp2_on_header_callback,
) void {
    c.nghttp2_session_callbacks_set_on_header_callback(cbs, @ptrCast(on_header_callback));
}

pub fn nghttp2_session_callbacks_set_on_begin_headers_callback(
    cbs: ?*nghttp2_session_callbacks,
    on_begin_headers_callback: nghttp2_on_begin_headers_callback,
) void {
    c.nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, @ptrCast(on_begin_headers_callback));
}

pub fn nghttp2_session_callbacks_set_rand_callback(
    cbs: ?*nghttp2_session_callbacks,
    rand_callback: nghttp2_rand_callback,
) void {
    c.nghttp2_session_callbacks_set_rand_callback(cbs, rand_callback);
}

// Session functions
pub fn nghttp2_session_client_new2(
    session_ptr: *?*nghttp2_session,
    callbacks: ?*const nghttp2_session_callbacks,
    user_data: ?*anyopaque,
    option: ?*const nghttp2_option,
) c_int {
    return c.nghttp2_session_client_new2(session_ptr, callbacks, user_data, option);
}

pub fn nghttp2_session_server_new2(
    session_ptr: *?*nghttp2_session,
    callbacks: ?*const nghttp2_session_callbacks,
    user_data: ?*anyopaque,
    option: ?*const nghttp2_option,
) c_int {
    return c.nghttp2_session_server_new2(session_ptr, callbacks, user_data, option);
}

pub fn nghttp2_session_del(session: ?*nghttp2_session) void {
    c.nghttp2_session_del(session);
}

pub fn nghttp2_session_mem_send2(session: ?*nghttp2_session, data_ptr: *?[*]const u8) nghttp2_ssize {
    var raw: [*c]const u8 = null;
    const n = c.nghttp2_session_mem_send2(session, &raw);
    data_ptr.* = raw;
    return n;
}

pub fn nghttp2_session_mem_recv2(session: ?*nghttp2_session, in: [*]const u8, inlen: usize) nghttp2_ssize {
    return c.nghttp2_session_mem_recv2(session, in, inlen);
}

pub fn nghttp2_session_want_read(session: ?*nghttp2_session) c_int {
    return c.nghttp2_session_want_read(session);
}

pub fn nghttp2_session_want_write(session: ?*nghttp2_session) c_int {
    return c.nghttp2_session_want_write(session);
}

pub fn nghttp2_submit_request2(
    session: ?*nghttp2_session,
    pri_spec: ?*const anyopaque,
    nva: [*]const nghttp2_nv,
    nvlen: usize,
    data_prd: ?*const nghttp2_data_provider2,
    stream_user_data: ?*anyopaque,
) i32 {
    return c.nghttp2_submit_request2(session, @ptrCast(@alignCast(pri_spec)), nva, nvlen, data_prd, stream_user_data);
}

pub fn nghttp2_submit_response2(
    session: ?*nghttp2_session,
    stream_id: i32,
    nva: [*]const nghttp2_nv,
    nvlen: usize,
    data_prd: ?*const nghttp2_data_provider2,
) c_int {
    return c.nghttp2_submit_response2(session, stream_id, nva, nvlen, data_prd);
}

pub fn nghttp2_submit_rst_stream(session: ?*nghttp2_session, flags: u8, stream_id: i32, error_code: u32) c_int {
    return c.nghttp2_submit_rst_stream(session, flags, stream_id, error_code);
}

pub fn nghttp2_submit_ping(session: ?*nghttp2_session, flags: u8, opaque_data: ?[*]const u8) c_int {
    return c.nghttp2_submit_ping(session, flags, opaque_data orelse null);
}

pub fn nghttp2_submit_settings(session: ?*nghttp2_session, flags: u8, iv: ?[*]const nghttp2_settings_entry, niv: usize) c_int {
    return c.nghttp2_submit_settings(session, flags, iv orelse null, niv);
}

pub fn nghttp2_session_get_stream_user_data(session: ?*nghttp2_session, stream_id: i32) ?*anyopaque {
    return c.nghttp2_session_get_stream_user_data(session, stream_id);
}

pub fn nghttp2_session_set_stream_user_data(session: ?*nghttp2_session, stream_id: i32, stream_user_data: ?*anyopaque) c_int {
    return c.nghttp2_session_set_stream_user_data(session, stream_id, stream_user_data);
}

pub fn nghttp2_session_get_remote_settings(session: ?*nghttp2_session, id: c_int) u32 {
    return c.nghttp2_session_get_remote_settings(session, @intCast(id));
}

// Utility functions
pub fn nghttp2_option_new(option_ptr: *?*nghttp2_option) c_int {
    return c.nghttp2_option_new(option_ptr);
}

pub fn nghttp2_option_del(option: ?*nghttp2_option) void {
    c.nghttp2_option_del(option);
}

pub fn nghttp2_option_set_max_deflate_dynamic_table_size(option: ?*nghttp2_option, val: usize) void {
    c.nghttp2_option_set_max_deflate_dynamic_table_size(option, val);
}

// Explicit HTTP/2 receive flow-control accounting.
pub fn nghttp2_option_set_no_auto_window_update(option: ?*nghttp2_option, val: c_int) void {
    c.nghttp2_option_set_no_auto_window_update(option, val);
}

pub fn nghttp2_session_consume_connection(session: ?*nghttp2_session, size: usize) c_int {
    return c.nghttp2_session_consume_connection(session, size);
}

pub fn nghttp2_session_set_local_window_size(session: ?*nghttp2_session, flags: u8, stream_id: i32, window_size: i32) c_int {
    return c.nghttp2_session_set_local_window_size(session, flags, stream_id, window_size);
}
