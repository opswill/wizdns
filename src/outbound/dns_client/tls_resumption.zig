// src/outbound/dns_client/tls_resumption.zig - TLS resumption cache failure policy

const platform = @import("../../platform/mod.zig");

const ssl = platform.bindings.ssl;

pub fn shouldDiscardAfterHandshakeFailure(err: anyerror) bool {
    return switch (err) {
        error.SSLConnectFailed,
        error.HandshakeTimeout,
        error.Timeout,
        error.NgtcpConnectionFailed,
        error.Nghttp3ConnectionFailed,
        => true,
        else => false,
    };
}

pub fn discard(cached_tls_session: *?*ssl.SSL_SESSION) void {
    if (cached_tls_session.*) |session| {
        ssl.SSL_SESSION_free(session);
        cached_tls_session.* = null;
    }
}
