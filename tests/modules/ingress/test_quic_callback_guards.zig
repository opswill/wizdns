// Ingress quic callback guards tests.

const std = @import("std");
const ti = @import("wizdns").internals;

test "ingress.doh.h3: callback guards tolerate missing user_data" {
    try std.testing.expect(ti.ingress.quic.callback_guards.connectionFromUserData("test.quic", "doh3", struct {}, null, "unit") == null);

    const dr = ti.ingress.doh.h3_response.dataReader();
    var vec: [1]@import("wizdns").platform.bindings.http3.Vec = undefined;
    var flags: u32 = 0;
    try std.testing.expectEqual(
        @import("wizdns").platform.bindings.http3.c.NGHTTP3_ERR_CALLBACK_FAILURE,
        dr.read_data.?(null, 1, &vec, vec.len, &flags, null, null),
    );
}

test "ingress.doq: callback guards tolerate missing user_data" {
    try std.testing.expect(ti.ingress.quic.callback_guards.connectionFromUserData("test.quic", "doq", struct {}, null, "unit") == null);
}
