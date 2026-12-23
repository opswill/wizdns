// QUIC listener TLS setup with protocol-specific ALPN selection.

const std = @import("std");
const config = @import("../../config/mod.zig");
const listener_tls = @import("../../transport/tls/listener_config.zig");
const quic = @import("../../transport/quic/runtime.zig");
const ssl = @import("../../platform/mod.zig").bindings.ssl;
const alpn = @import("../../wire/mod.zig").alpn;

pub fn makeServerSslCtx(
    allocator: std.mem.Allocator,
    tls_cfg: config.types.ListenerTLSConfig,
    comptime matches: fn ([]const u8) bool,
) !*ssl.SSL_CTX {
    const Callback = struct {
        fn select(
            _: ?*ssl.SSL,
            out: [*c][*c]const u8,
            outlen: [*c]u8,
            offered: [*c]const u8,
            len: c_uint,
            _: ?*anyopaque,
        ) callconv(.c) c_int {
            const selected = alpn.firstOfferedMatching(offered[0..len], matches) orelse return ssl.SSL_TLSEXT_ERR_NOACK;
            out.* = selected.ptr;
            outlen.* = @intCast(selected.len);
            return ssl.SSL_TLSEXT_ERR_OK;
        }
    };

    const ctx = try quic.makeServerSslCtxBase(allocator, listener_tls.fromConfigLike(tls_cfg));
    ssl.SSL_CTX_set_alpn_select_cb(ctx, @ptrCast(@constCast(&Callback.select)), null);
    return ctx;
}
