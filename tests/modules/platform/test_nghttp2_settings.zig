// Verify typed nghttp2 SETTINGS entries produce the expected HTTP/2 wire payload.
const std = @import("std");
const h2 = @import("wizdns").platform.bindings.http2;

test "nghttp2 typed settings preserve multiple IDs and unsigned values" {
    var callbacks: ?*h2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
    defer h2.nghttp2_session_callbacks_del(callbacks);
    var session: ?*h2.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&session, callbacks, null, null));
    defer h2.nghttp2_session_del(session);
    const settings = [_]h2.nghttp2_settings_entry{
        .{ .settings_id = h2.NGHTTP2_SETTINGS_HEADER_TABLE_SIZE, .value = 0 },
        .{ .settings_id = h2.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = 0x80000001 },
    };
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_settings(session, h2.NGHTTP2_FLAG_NONE, &settings, settings.len));
    var data: ?[*]const u8 = null;
    const length = h2.nghttp2_session_mem_send2(session, &data);
    try std.testing.expectEqual(@as(isize, 21), length);
    const expected = [_]u8{
        0, 0, 12, 4, 0, 0, 0, 0, 0,
        0, 1, 0,  0, 0, 0, 0, 3, 0x80,
        0, 0, 1,
    };
    try std.testing.expectEqualSlices(u8, &expected, data.?[0..@intCast(length)]);
}
