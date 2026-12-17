// ingress/doh/h3/tls.zig - DoH3 server TLS and ALPN setup.

const std = @import("std");
const config = @import("../../../config/mod.zig");
const listener_tls = @import("../../../transport/tls/listener_config.zig");
const quic_runtime = @import("../../../transport/quic/runtime.zig");

const platform = @import("../../../platform/mod.zig");
const alpn = @import("../../../wire/mod.zig").alpn;
const boringssl = platform.bindings.ssl;

pub fn makeServerSslCtx(allocator: std.mem.Allocator, tls_cfg: config.types.ListenerTLSConfig) !*boringssl.SSL_CTX {
    const runtime_tls_cfg = listener_tls.fromConfigLike(tls_cfg);
    const ctx = try quic_runtime.makeServerSslCtxBase(allocator, runtime_tls_cfg);

    boringssl.SSL_CTX_set_alpn_select_cb(ctx, @ptrCast(@constCast(&alpnSelectH3)), null);
    return ctx;
}

fn alpnSelectH3(
    ssl: ?*boringssl.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    arg: ?*anyopaque,
) callconv(.c) c_int {
    _ = ssl;
    _ = arg;

    const buf = in[0..inlen];
    if (alpn.firstOfferedMatching(buf, alpn.isHttp3)) |selected| {
        out.* = selected.ptr;
        outlen.* = @intCast(selected.len);
        return boringssl.SSL_TLSEXT_ERR_OK;
    }
    return boringssl.SSL_TLSEXT_ERR_NOACK;
}
