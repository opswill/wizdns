// Verify BoringSSL TLS policy scalar widths against the installed C headers.
const std = @import("std");
const bindings = @import("wizdns").platform.bindings;
const ssl = bindings.ssl;
const c = bindings.quic.c;

test "BoringSSL TLS policy bindings match native scalar widths" {
    inline for (.{ "SSL_CTX_set_max_proto_version", "SSL_CTX_set_options", "SSL_CTX_sess_number", "SSL_set_shed_handshake_config" }) |name| {
        const actual = @typeInfo(@TypeOf(@field(ssl, name))).@"fn";
        const expected = @typeInfo(@TypeOf(@field(c, name))).@"fn";
        try std.testing.expect(actual.return_type.? == expected.return_type.?);
        if (actual.param_types.len > 1) try std.testing.expect(actual.param_types[1].? == expected.param_types[1].?);
    }
    try std.testing.expectEqual(@as(c_int, c.SSL_SESS_CACHE_OFF), ssl.SSL_SESS_CACHE_OFF);
    try std.testing.expectEqual(@as(u32, c.SSL_OP_NO_TICKET), ssl.SSL_OP_NO_TICKET);
}
