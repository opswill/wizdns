// BoringSSL C bindings used by TLS and QUIC transports.

const builtin = @import("builtin");
const std = @import("std");
const compat_socket = @import("../compat/socket.zig");

pub const SSL_FILETYPE_PEM = 1;

pub const SSL_ERROR_WANT_READ = 2;
pub const SSL_ERROR_WANT_WRITE = 3;
pub const SSL_ERROR_SYSCALL = 5;
pub const SSL_ERROR_ZERO_RETURN = 6;

pub const SSL_VERIFY_NONE = 0;
pub const SSL_VERIFY_PEER = 1;
pub const SSL_TLSEXT_ERR_OK: c_int = 0;
pub const SSL_TLSEXT_ERR_ALERT_FATAL: c_int = 2;
pub const SSL_TLSEXT_ERR_NOACK: c_int = 3;
pub const OPENSSL_NPN_NEGOTIATED: c_int = 1;
pub const SSL_SESS_CACHE_CLIENT: c_int = 0x0001;
pub const SSL_SESS_CACHE_OFF: c_int = 0;
pub const SSL_OP_NO_TICKET: u32 = 0x00004000;
pub const SSL_MODE_ENABLE_PARTIAL_WRITE: u32 = 0x00000001;
pub const SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: u32 = 0x00000002;

// Opaque C-owned types
pub const SSL_CTX = opaque {};
pub const X509_STORE = opaque {};
pub const SSL = opaque {};
pub const SSL_SESSION = opaque {};
pub const SSL_METHOD = opaque {};

pub const SSL_new_session_cb = ?*const fn (ssl: ?*SSL, session: ?*SSL_SESSION) callconv(.c) c_int;

// SSL context and method functions
pub extern "c" fn OPENSSL_init_ssl(opts: u64, settings: ?*anyopaque) c_int;

pub extern "c" fn TLS_client_method() ?*const SSL_METHOD;
pub extern "c" fn TLS_server_method() ?*const SSL_METHOD;

pub extern "c" fn SSL_CTX_new(method: ?*const SSL_METHOD) ?*SSL_CTX;
pub extern "c" fn SSL_CTX_free(ctx: ?*SSL_CTX) void;
pub extern "c" fn SSL_CTX_set_verify(ctx: ?*SSL_CTX, mode: c_int, callback: ?*anyopaque) void;
pub extern "c" fn SSL_CTX_get_cert_store(ctx: *const SSL_CTX) *X509_STORE;
pub extern "c" fn SSL_CTX_set_cert_store(ctx: *SSL_CTX, store: *X509_STORE) void;
pub extern "c" fn X509_STORE_new() ?*X509_STORE;
pub extern "c" fn X509_STORE_dup_ref(store: *const X509_STORE) *X509_STORE;
pub extern "c" fn X509_STORE_free(store: ?*X509_STORE) void;
pub extern "c" fn X509_STORE_load_locations(store: *X509_STORE, ca_file: ?[*:0]const u8, ca_path: ?[*:0]const u8) c_int;
pub extern "c" fn X509_STORE_set_default_paths(store: *X509_STORE) c_int;
pub extern "c" fn SSL_CTX_use_certificate_chain_file(ctx: ?*SSL_CTX, file: [*:0]const u8) c_int;
pub extern "c" fn SSL_CTX_use_PrivateKey_file(ctx: ?*SSL_CTX, file: [*:0]const u8, type_: c_int) c_int;
pub extern "c" fn SSL_CTX_check_private_key(ctx: ?*SSL_CTX) c_int;
pub extern "c" fn SSL_CTX_set_min_proto_version(ctx: ?*SSL_CTX, version: u16) c_int;
pub extern "c" fn SSL_CTX_set_max_proto_version(ctx: ?*SSL_CTX, version: u16) c_int;
pub extern "c" fn SSL_CTX_set_options(ctx: ?*SSL_CTX, options: u32) u32;
pub extern "c" fn SSL_CTX_set_mode(ctx: ?*SSL_CTX, mode: u32) u32;
pub extern "c" fn SSL_CTX_set_session_id_context(ctx: ?*SSL_CTX, sid_ctx: [*]const u8, sid_ctx_len: usize) c_int;
pub extern "c" fn SSL_CTX_set_alpn_protos(ctx: ?*SSL_CTX, protos: [*]const u8, protos_len: usize) c_int;
pub extern "c" fn SSL_CTX_set_alpn_select_cb(ctx: ?*SSL_CTX, cb: ?*anyopaque, arg: ?*anyopaque) void;
pub extern "c" fn SSL_CTX_set_session_cache_mode(ctx: ?*SSL_CTX, mode: c_int) c_int;
pub extern "c" fn SSL_CTX_set_timeout(ctx: ?*SSL_CTX, timeout: u32) u32;
pub extern "c" fn SSL_CTX_sess_number(ctx: ?*const SSL_CTX) usize;
pub extern "c" fn SSL_CTX_sess_set_new_cb(ctx: ?*SSL_CTX, cb: SSL_new_session_cb) void;
pub extern "c" fn SSL_CTX_set_num_tickets(ctx: ?*SSL_CTX, num_tickets: usize) c_int;
pub extern "c" fn SSL_CTX_set_ex_data(ctx: ?*SSL_CTX, idx: c_int, data: ?*anyopaque) c_int;
pub extern "c" fn SSL_CTX_get_ex_data(ctx: ?*const SSL_CTX, idx: c_int) ?*anyopaque;
// Server ALPN selection helper for SSL_CTX_set_alpn_select_cb.
pub extern "c" fn SSL_select_next_proto(
    out: [*c][*c]u8,
    out_len: [*c]u8,
    peer: [*c]const u8,
    peer_len: c_uint,
    supported: [*c]const u8,
    supported_len: c_uint,
) c_int;

// SSL session functions
pub extern "c" fn SSL_new(ctx: ?*SSL_CTX) ?*SSL;
pub extern "c" fn SSL_set_shed_handshake_config(ssl: *SSL, enable: c_int) void;
pub extern "c" fn SSL_free(ssl: ?*SSL) void;
pub extern "c" fn SSL_get_SSL_CTX(ssl: ?*const SSL) ?*SSL_CTX;
pub extern "c" fn SSL_get1_session(ssl: ?*SSL) ?*SSL_SESSION;
pub extern "c" fn SSL_set_session(ssl: ?*SSL, session: ?*SSL_SESSION) c_int;
pub extern "c" fn SSL_session_reused(ssl: ?*const SSL) c_int;
pub extern "c" fn SSL_SESSION_up_ref(session: ?*SSL_SESSION) c_int;
pub extern "c" fn SSL_SESSION_free(session: ?*SSL_SESSION) void;
pub extern "c" fn SSL_SESSION_is_resumable(session: ?*const SSL_SESSION) c_int;
pub extern "c" fn SSL_SESSION_get_protocol_version(session: ?*const SSL_SESSION) u16;
pub extern "c" fn SSL_set_fd(ssl: ?*SSL, fd: c_int) c_int;
pub extern "c" fn SSL_connect(ssl: ?*SSL) c_int;
pub extern "c" fn SSL_accept(ssl: ?*SSL) c_int;
pub extern "c" fn SSL_read(ssl: ?*SSL, buf: [*]u8, num: c_int) c_int;
pub extern "c" fn SSL_write(ssl: ?*SSL, buf: [*]const u8, num: c_int) c_int;
// Reports buffered input; BoringSSL TLS does not read ahead.
pub extern "c" fn SSL_has_pending(ssl: ?*SSL) c_int;
pub extern "c" fn SSL_shutdown(ssl: ?*SSL) c_int;
pub extern "c" fn SSL_get_error(ssl: ?*SSL, ret: c_int) c_int;
pub extern "c" fn SSL_set_connect_state(ssl: ?*SSL) void;
pub extern "c" fn SSL_set_accept_state(ssl: ?*SSL) void;
pub const X509_VERIFY_PARAM = opaque {};
pub extern "c" fn SSL_get0_param(session: *SSL) *X509_VERIFY_PARAM;
pub extern "c" fn SSL_set1_host(session: *SSL, hostname: [*:0]const u8) c_int;
pub extern "c" fn X509_VERIFY_PARAM_set1_ip_asc(param: *X509_VERIFY_PARAM, ip: [*:0]const u8) c_int;
pub extern "c" fn SSL_set_tlsext_host_name(ssl: ?*SSL, name: [*:0]const u8) c_int;
pub extern "c" fn SSL_get0_alpn_selected(ssl: ?*SSL, data: [*c][*c]const u8, len: [*c]c_uint) void;
pub extern "c" fn SSL_set_ex_data(ssl: ?*SSL, idx: c_int, arg: ?*anyopaque) c_int;
pub extern "c" fn SSL_set_quic_use_legacy_codepoint(ssl: ?*SSL, use_legacy: c_int) void;

pub fn setSocketFd(ssl_: *SSL, socket_fd: compat_socket.socket_t) !void {
    const fd: c_int = if (builtin.os.tag == .windows)
        std.math.cast(c_int, socket_fd) orelse return error.SSLSetFdFailed
    else
        @intCast(socket_fd);
    if (SSL_set_fd(ssl_, fd) != 1) return error.SSLSetFdFailed;
}

// Helper macros as inline functions
pub inline fn SSL_set_app_data(ssl_: ?*SSL, arg: ?*anyopaque) c_int {
    return SSL_set_ex_data(ssl_, 0, arg);
}

// Random functions
pub extern "c" fn RAND_bytes(buf: [*]u8, len: usize) c_int;

// TLS version constants
pub const TLS1_VERSION = 0x0301;
pub const TLS1_1_VERSION = 0x0302;
pub const TLS1_2_VERSION = 0x0303;
pub const TLS1_3_VERSION = 0x0304;
