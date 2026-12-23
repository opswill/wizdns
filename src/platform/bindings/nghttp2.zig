// nghttp2 C bindings used by inbound and outbound HTTP/2 sessions.

pub const NGHTTP2_CLIENT_CONNECTION_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const NGHTTP2_CLIENT_CONNECTION_PREFACE_LEN = 24;

// Error codes
pub const NGHTTP2_ERR_NOMEM = -901;
pub const NGHTTP2_ERR_STREAM_CLOSED = -510;
pub const NGHTTP2_ERR_INVALID_STREAM_ID = -513;
pub const NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE = -521;
pub const NGHTTP2_ERR_CALLBACK_FAILURE = -902;

// Flags
pub const NGHTTP2_FLAG_NONE = 0;
pub const NGHTTP2_FLAG_END_STREAM = 0x01;
pub const NGHTTP2_FLAG_ACK = 0x01;

// Frame types
pub const NGHTTP2_SETTINGS = 0x04;

// Data flags
pub const NGHTTP2_DATA_FLAG_EOF = 0x01;

// NV flags
pub const NGHTTP2_NV_FLAG_NO_INDEX = 0x01;
pub const NGHTTP2_NV_FLAG_NO_COPY_NAME = 0x02;
pub const NGHTTP2_NV_FLAG_NO_COPY_VALUE = 0x04;

// HTTP/2 error and settings IDs.
pub const NGHTTP2_NO_ERROR: u32 = 0x0;
pub const NGHTTP2_REFUSED_STREAM: u32 = 0x7;
pub const NGHTTP2_SETTINGS_HEADER_TABLE_SIZE = 0x01;
pub const NGHTTP2_SETTINGS_ENABLE_PUSH = 0x02;
pub const NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS = 0x03;
pub const NGHTTP2_INITIAL_MAX_CONCURRENT_STREAMS: u32 = 0x7fffffff;

// Opaque types
pub const nghttp2_session = opaque {};
pub const nghttp2_option = opaque {};
pub const nghttp2_ssize = isize;

pub const nghttp2_settings_entry = extern struct {
    settings_id: i32,
    value: u32,
};

// HEADERS frame categories.
pub const NGHTTP2_HCAT_REQUEST: c_int = 0;
pub const NGHTTP2_HCAT_RESPONSE: c_int = 1;
pub const NGHTTP2_HCAT_PUSH_RESPONSE: c_int = 2;
pub const NGHTTP2_HCAT_HEADERS: c_int = 3;

// Frame header
pub const nghttp2_frame_hd = extern struct {
    // The C length field is size_t on every target.
    length: usize,
    stream_id: i32,
    type: u8,
    flags: u8,
    reserved: u8,
};

pub const nghttp2_priority_spec = extern struct {
    stream_id: i32,
    weight: i32,
    exclusive: u8,
};

pub const nghttp2_headers = extern struct {
    hd: nghttp2_frame_hd,
    padlen: usize,
    pri_spec: nghttp2_priority_spec,
    nva: ?[*]nghttp2_nv,
    nvlen: usize,
    cat: c_int,
};

// Name-Value pair
pub const nghttp2_nv = extern struct {
    name: [*]u8,
    value: [*]u8,
    namelen: usize,
    valuelen: usize,
    flags: u8,
};

// Data provider
// NOTE: In nghttp2 this is a C union (fd OR ptr). Using a struct here will
// corrupt ABI and can cause crashes inside nghttp2.
pub const nghttp2_data_source = extern union {
    fd: c_int,
    ptr: ?*anyopaque,
};

pub const nghttp2_data_source_read_callback2 = ?*const fn (
    session: ?*nghttp2_session,
    stream_id: i32,
    buf: [*]u8,
    length: usize,
    data_flags: [*]u32,
    source: [*]nghttp2_data_source,
    user_data: ?*anyopaque,
) callconv(.c) nghttp2_ssize;

pub const nghttp2_data_provider2 = extern struct {
    source: nghttp2_data_source,
    read_callback: nghttp2_data_source_read_callback2,
};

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

pub const nghttp2_session_callbacks = opaque {};

// Session callback functions
pub extern "c" fn nghttp2_session_callbacks_new(callbacks_ptr: *?*nghttp2_session_callbacks) c_int;
pub extern "c" fn nghttp2_session_callbacks_del(callbacks: ?*nghttp2_session_callbacks) void;
pub extern "c" fn nghttp2_session_callbacks_set_on_frame_recv_callback(cbs: ?*nghttp2_session_callbacks, on_frame_recv_callback: nghttp2_on_frame_recv_callback) void;
pub extern "c" fn nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs: ?*nghttp2_session_callbacks, on_data_chunk_recv_callback: nghttp2_on_data_chunk_recv_callback) void;
pub extern "c" fn nghttp2_session_callbacks_set_on_stream_close_callback(cbs: ?*nghttp2_session_callbacks, on_stream_close_callback: nghttp2_on_stream_close_callback) void;
pub extern "c" fn nghttp2_session_callbacks_set_on_header_callback(cbs: ?*nghttp2_session_callbacks, on_header_callback: nghttp2_on_header_callback) void;
pub extern "c" fn nghttp2_session_callbacks_set_on_begin_headers_callback(cbs: ?*nghttp2_session_callbacks, on_begin_headers_callback: nghttp2_on_begin_headers_callback) void;

// Session functions
pub extern "c" fn nghttp2_session_client_new2(session_ptr: *?*nghttp2_session, callbacks: ?*const nghttp2_session_callbacks, user_data: ?*anyopaque, option: ?*const nghttp2_option) c_int;
pub extern "c" fn nghttp2_session_server_new2(session_ptr: *?*nghttp2_session, callbacks: ?*const nghttp2_session_callbacks, user_data: ?*anyopaque, option: ?*const nghttp2_option) c_int;
pub extern "c" fn nghttp2_session_del(session: ?*nghttp2_session) void;
pub extern "c" fn nghttp2_session_mem_send2(session: ?*nghttp2_session, data_ptr: *?[*]const u8) nghttp2_ssize;
pub extern "c" fn nghttp2_session_mem_recv2(session: ?*nghttp2_session, in: [*]const u8, inlen: usize) nghttp2_ssize;
pub extern "c" fn nghttp2_session_want_read(session: ?*nghttp2_session) c_int;
pub extern "c" fn nghttp2_session_want_write(session: ?*nghttp2_session) c_int;
pub extern "c" fn nghttp2_submit_request2(session: ?*nghttp2_session, pri_spec: ?*const anyopaque, nva: [*]const nghttp2_nv, nvlen: usize, data_prd: ?*const nghttp2_data_provider2, stream_user_data: ?*anyopaque) i32;
pub extern "c" fn nghttp2_submit_response2(session: ?*nghttp2_session, stream_id: i32, nva: [*]const nghttp2_nv, nvlen: usize, data_prd: ?*const nghttp2_data_provider2) c_int;
pub extern "c" fn nghttp2_submit_rst_stream(session: ?*nghttp2_session, flags: u8, stream_id: i32, error_code: u32) c_int;
pub extern "c" fn nghttp2_submit_ping(session: ?*nghttp2_session, flags: u8, opaque_data: ?[*]const u8) c_int;
pub extern "c" fn nghttp2_submit_settings(session: ?*nghttp2_session, flags: u8, iv: ?[*]const nghttp2_settings_entry, niv: usize) c_int;
pub extern "c" fn nghttp2_session_get_stream_user_data(session: ?*nghttp2_session, stream_id: i32) ?*anyopaque;
pub extern "c" fn nghttp2_session_set_stream_user_data(session: ?*nghttp2_session, stream_id: i32, stream_user_data: ?*anyopaque) c_int;
pub extern "c" fn nghttp2_session_get_remote_settings(session: ?*nghttp2_session, id: c_int) u32;

// Utility functions
pub extern "c" fn nghttp2_option_new(option_ptr: *?*nghttp2_option) c_int;
pub extern "c" fn nghttp2_option_del(option: ?*nghttp2_option) void;
pub extern "c" fn nghttp2_option_set_max_deflate_dynamic_table_size(option: ?*nghttp2_option, val: usize) void;

// Explicit HTTP/2 receive flow-control accounting.
pub extern "c" fn nghttp2_option_set_no_auto_window_update(option: ?*nghttp2_option, val: c_int) void;
pub extern "c" fn nghttp2_session_consume_connection(session: ?*nghttp2_session, size: usize) c_int;
pub extern "c" fn nghttp2_session_set_local_window_size(session: ?*nghttp2_session, flags: u8, stream_id: i32, window_size: i32) c_int;
