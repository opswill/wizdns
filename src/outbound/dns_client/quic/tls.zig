// Shared QUIC client TLS context and session initialization.
const std = @import("std");

const platform = @import("../../../platform/mod.zig");
const tls_context = @import("../../../transport/tls/context.zig");

const boringssl = platform.bindings.ssl;
const ngtcp2 = platform.bindings.quic;

pub fn initClientSslCtx(
    allocator: std.mem.Allocator,
    tls_config_opt: ?tls_context.TLSConfig,
    default_alpn_wire: []const u8,
) !*boringssl.SSL_CTX {
    const method = boringssl.TLS_client_method();
    const ssl_ctx = boringssl.SSL_CTX_new(method) orelse return error.SSLContextFailed;
    errdefer boringssl.SSL_CTX_free(ssl_ctx);

    const cfg_result = ngtcp2.c.ngtcp2_crypto_boringssl_configure_client_context(@ptrCast(ssl_ctx));
    if (cfg_result != 0) return error.ConfigureFailed;

    var tls_cfg: tls_context.TLSConfig = tls_config_opt orelse .{};
    tls_cfg.min_version = .tls_1_3;

    if (boringssl.SSL_CTX_set_min_proto_version(ssl_ctx, boringssl.TLS1_3_VERSION) != 1) {
        return error.SSLSetMinVersionFailed;
    }

    try tls_context.configureContextSecurity(allocator, ssl_ctx, tls_cfg);

    if (tls_cfg.alpn_protocols) |protocols| {
        if (protocols.len != 0) {
            var alpn_buf = try std.ArrayList(u8).initCapacity(allocator, 32);
            defer alpn_buf.deinit(allocator);
            for (protocols) |proto| {
                if (proto.len == 0) return error.InvalidALPNProtocol;
                if (proto.len > 255) return error.ALPNProtocolTooLong;
                try alpn_buf.append(allocator, @intCast(proto.len));
                try alpn_buf.appendSlice(allocator, proto);
            }
            if (boringssl.SSL_CTX_set_alpn_protos(ssl_ctx, alpn_buf.items.ptr, alpn_buf.items.len) != 0) {
                return error.SSLSetALPNFailed;
            }
            return ssl_ctx;
        }
    }

    if (boringssl.SSL_CTX_set_alpn_protos(ssl_ctx, default_alpn_wire.ptr, default_alpn_wire.len) != 0) {
        return error.SSLSetALPNFailed;
    }
    return ssl_ctx;
}

pub fn initClientSsl(
    allocator: std.mem.Allocator,
    ssl_ctx: *boringssl.SSL_CTX,
    tls_config_opt: ?tls_context.TLSConfig,
    peer_name: []const u8,
) !*boringssl.SSL {
    const ssl = boringssl.SSL_new(ssl_ctx) orelse return error.SSLNewFailed;
    errdefer boringssl.SSL_free(ssl);
    boringssl.SSL_set_shed_handshake_config(ssl, 1);

    boringssl.SSL_set_connect_state(ssl);
    boringssl.SSL_set_quic_use_legacy_codepoint(ssl, 0);

    const server_name = if (tls_config_opt) |cfg| cfg.server_name orelse peer_name else peer_name;
    try tls_context.configureClientIdentity(allocator, ssl, server_name);
    return ssl;
}
