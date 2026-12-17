// platform/bindings/mod.zig - C 库绑定模块入口

/// BoringSSL/OpenSSL 绑定（TLS/SSL 支持）
pub const ssl = @import("boringssl.zig");

/// PCRE2 绑定（正则表达式）
pub const regex = @import("pcre2.zig");

/// nghttp2 绑定（HTTP/2）
pub const http2 = @import("nghttp2.zig");

/// nghttp3 绑定（HTTP/3）
pub const http3 = @import("nghttp3.zig");

/// ngtcp2 绑定（QUIC）
pub const quic = @import("ngtcp2.zig");

pub const protocol_error = @import("protocol_error.zig");
