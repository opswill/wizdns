// Native H3 control pressure preserves QPACK byte guards and bounds storage alongside pending requests.
const std = @import("std");
const h3 = @import("wizdns").platform.bindings.http3;
const NativeMemory = @import("../../../support/transport/http3_memory.zig").Memory;

fn newConnection(memory: *const h3.c.nghttp3_mem, conn: *?*h3.Connection) c_int {
    const callbacks = std.mem.zeroes(h3.ConnectionCallbacks);
    var settings: h3.ConnectionSettings = undefined;
    h3.settings_default(&settings);
    return h3.c.nghttp3_conn_server_new(conn, &callbacks, &settings, memory, null);
}

test "native H3 QPACK control byte guards reject uninterrupted input without allocating" {
    for ([_]usize{ 1, 64 }) |fragment| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var memory: NativeMemory = .{ .allocator = arena.allocator() };
        const api = memory.api();
        var conn: ?*h3.Connection = null;
        try std.testing.expectEqual(0, newConnection(&api, &conn));
        defer if (conn) |value| h3.conn_del(value);
        h3.conn_set_max_client_streams_bidi(conn.?, 2);
        try std.testing.expectEqual(3, h3.conn_read_stream2(conn.?, 2, &.{ 0, 4, 0 }, 3, 0, 0));
        try std.testing.expectEqual(1, h3.conn_read_stream2(conn.?, 6, &.{2}, 1, 0, 0));
        for (0..2) |i| try std.testing.expect(h3.conn_read_stream2(conn.?, @intCast(i * 4), &.{}, 0, 0, 0) >= 0);
        const live = memory.live_bytes;
        const calls = memory.calls;
        memory.fail_after = calls;
        const instruction: u8 = 0x20;
        const bytes: [64]u8 = @splat(instruction);
        // Locked nghttp3 bounds uninterrupted encoder bytes independently of flow credit.
        const limit: usize = 128 * 1024;
        for (0..limit / fragment) |_| try std.testing.expectEqual(@as(isize, @intCast(fragment)), h3.conn_read_stream2(conn.?, 6, &bytes, fragment, 0, 0));
        try std.testing.expectEqual(h3.c.NGHTTP3_ERR_QPACK_ENCODER_STREAM_ERROR, h3.conn_read_stream2(conn.?, 6, &.{instruction}, 1, 0, 0));
        try std.testing.expectEqual(h3.c.NGHTTP3_QPACK_ENCODER_STREAM_ERROR, h3.err_infer_quic_app_error_code(h3.c.NGHTTP3_ERR_QPACK_ENCODER_STREAM_ERROR));
        try std.testing.expectEqual(live, memory.live_bytes);
        try std.testing.expectEqual(calls, memory.calls);
        h3.conn_del(conn.?);
        conn = null;
        try std.testing.expectEqual(0, memory.live_bytes);
        try std.testing.expectEqual(calls, memory.calls);
    }

    // nghttp3 >= 1.20 bounds QPACK decoder stream cancellation tracking via a capped gap tracker.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var memory: NativeMemory = .{ .allocator = arena.allocator() };
    const api = memory.api();
    var conn: ?*h3.Connection = null;
    try std.testing.expectEqual(0, newConnection(&api, &conn));
    defer if (conn) |value| h3.conn_del(value);
    h3.conn_set_max_client_streams_bidi(conn.?, 2);
    try std.testing.expectEqual(3, h3.conn_read_stream2(conn.?, 2, &.{ 0, 4, 0 }, 3, 0, 0));
    try std.testing.expectEqual(1, h3.conn_read_stream2(conn.?, 6, &.{3}, 1, 0, 0));
    const cancel_stream0: [64]u8 = @splat(0x40);
    // First cancellation populates cancel_idtr; repeated cancellations must not allocate further.
    try std.testing.expectEqual(@as(isize, 1), h3.conn_read_stream2(conn.?, 6, &.{0x40}, 1, 0, 0));
    const live = memory.live_bytes;
    const calls = memory.calls;
    memory.fail_after = calls;
    for (0..64) |_| try std.testing.expectEqual(@as(isize, @intCast(cancel_stream0.len)), h3.conn_read_stream2(conn.?, 6, &cancel_stream0, cancel_stream0.len, 0, 0));
    try std.testing.expectEqual(live, memory.live_bytes);
    try std.testing.expectEqual(calls, memory.calls);
    h3.conn_del(conn.?);
    conn = null;
    try std.testing.expectEqual(0, memory.live_bytes);
    try std.testing.expectEqual(calls, memory.calls);
}

test "native H3 unknown SETTINGS and control flood stay bounded with pending requests" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var memory: NativeMemory = .{ .allocator = arena.allocator() };
    const api = memory.api();
    var conn: ?*h3.Connection = null;
    try std.testing.expectEqual(0, newConnection(&api, &conn));
    defer if (conn) |value| h3.conn_del(value);
    h3.conn_set_max_client_streams_bidi(conn.?, 2);
    const control = [_]u8{ 0, 4, 0x80, 0, 0xc0, 0 };
    try std.testing.expectEqual(@as(isize, @intCast(control.len)), h3.conn_read_stream2(conn.?, 2, &control, control.len, 0, 0));
    for (0..2) |i| try std.testing.expect(h3.conn_read_stream2(conn.?, @intCast(i * 4), &.{}, 0, 0, 0) >= 0);
    const live = memory.live_bytes;
    const calls = memory.calls;
    memory.fail_after = calls;
    for (0..4096) |i| {
        const id: u32 = @intCast(65536 + i);
        const entry = [_]u8{ 0x80 | @as(u8, @intCast(id >> 24)), @truncate(id >> 16), @truncate(id >> 8), @truncate(id), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
        for (entry) |byte| try std.testing.expectEqual(1, h3.conn_read_stream2(conn.?, 2, &.{byte}, 1, 0, 0));
    }
    const payload: [4096]u8 = @splat(0xa5);
    for (1..4) |wave| {
        const ts: u64 = @intCast(wave * h3.c.NGHTTP3_SECONDS);
        try std.testing.expectEqual(3, h3.conn_read_stream2(conn.?, 2, &.{ 0x21, 0x50, 0 }, 3, 0, ts));
        try std.testing.expectEqual(@as(isize, @intCast(payload.len)), h3.conn_read_stream2(conn.?, 2, &payload, payload.len, 0, ts));
    }
    var defaults: h3.ConnectionSettings = undefined;
    h3.settings_default(&defaults);
    const ts = 4 * h3.c.NGHTTP3_SECONDS;
    for (0..defaults.glitch_ratelim_burst) |_| try std.testing.expectEqual(2, h3.conn_read_stream2(conn.?, 2, &.{ 0x21, 0 }, 2, 0, ts));
    try std.testing.expectEqual(h3.c.NGHTTP3_ERR_H3_EXCESSIVE_LOAD, h3.conn_read_stream2(conn.?, 2, &.{ 0x21, 0 }, 2, 0, ts));
    try std.testing.expectEqual(h3.c.NGHTTP3_H3_EXCESSIVE_LOAD, h3.err_infer_quic_app_error_code(h3.c.NGHTTP3_ERR_H3_EXCESSIVE_LOAD));
    try std.testing.expectEqual(live, memory.live_bytes);
    try std.testing.expectEqual(calls, memory.calls);
    h3.conn_del(conn.?);
    conn = null;
    try std.testing.expectEqual(0, memory.live_bytes);
    try std.testing.expectEqual(calls, memory.calls);
}
