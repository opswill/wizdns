// DoH3 callback error propagation tests.

const std = @import("std");
const wizdns = @import("wizdns");
const callbacks = wizdns.internals.ingress.doh.h3_callbacks;
const nghttp3 = wizdns.platform.bindings.http3;

test "ingress.doh3: end-stream shared storage exhaustion rejects only the stream" {
    const Connection = struct {
        rejected_stream: ?i64 = null,
        pub fn handleRequestEndStream(_: *@This(), _: i64) error{CapacityExceeded}!void {
            return error.CapacityExceeded;
        }
        pub fn rejectStreamCapacity(self: *@This(), stream_id: i64) void {
            self.rejected_stream = stream_id;
        }
    };
    const Handlers = callbacks.Handlers(Connection);

    var conn = Connection{};
    const h3_conn: *nghttp3.Connection = @ptrFromInt(1);
    const result = Handlers.http3EndStreamCallback(h3_conn, 7, &conn, null);

    try std.testing.expectEqual(@as(c_int, 0), result);
    try std.testing.expectEqual(@as(?i64, 7), conn.rejected_stream);
}

test "ingress.doh3: parser failure saves application close without calling QUIC inside its callback" {
    const q = wizdns.platform.bindings.quic;
    const Connection = struct {
        h3: *nghttp3.Connection,
        conn: *q.Connection = undefined,
        close_error: ?q.c.ngtcp2_ccerr = null,
    };
    var native: ?*nghttp3.Connection = null;
    const native_callbacks: nghttp3.ConnectionCallbacks = std.mem.zeroes(nghttp3.ConnectionCallbacks);
    var settings: nghttp3.ConnectionSettings = undefined;
    nghttp3.settings_default(&settings);
    try std.testing.expectEqual(0, nghttp3.c.nghttp3_conn_server_new(&native, &native_callbacks, &settings, null, null));
    defer nghttp3.conn_del(native.?);
    var conn: Connection = .{ .h3 = native.? };
    const invalid = [_]u8{ 4, 0 }; // SETTINGS is forbidden on a request stream.
    const result = callbacks.Handlers(Connection).recvStreamDataCallback(null, 0, 0, 0, &invalid, invalid.len, &conn, null);
    try std.testing.expectEqual(q.c.NGTCP2_ERR_CALLBACK_FAILURE, result);
    const close_error = conn.close_error.?;
    try std.testing.expectEqual(@as(c_uint, q.c.NGTCP2_CCERR_TYPE_APPLICATION), close_error.type);
    try std.testing.expectEqual(nghttp3.c.NGHTTP3_H3_FRAME_UNEXPECTED, close_error.error_code);
}
