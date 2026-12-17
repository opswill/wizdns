// Native H3 stream indices preserve exact identity and roll back allocator failures.
const std = @import("std");
const h3 = @import("wizdns").platform.bindings.http3;

const NativeMemory = @import("../../../support/transport/http3_memory.zig").Memory;

fn newConnection(memory: *const h3.c.nghttp3_mem, conn: *?*h3.Connection) c_int {
    const callbacks = std.mem.zeroes(h3.ConnectionCallbacks);
    var settings: h3.ConnectionSettings = undefined;
    h3.settings_default(&settings);
    return h3.c.nghttp3_conn_server_new(conn, &callbacks, &settings, memory, null);
}

fn openStream(conn: *h3.Connection, index: usize) isize {
    return h3.conn_read_stream2(conn, @intCast(index * 4), &.{}, 0, 0, 0);
}

test "native H3 index distinguishes missing keys between live streams and frees partial connections" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var memory: NativeMemory = .{ .allocator = arena.allocator() };
    const api = memory.api();
    var conn: ?*h3.Connection = null;
    try std.testing.expectEqual(0, newConnection(&api, &conn));
    defer if (conn) |value| h3.conn_del(value);
    h3.conn_set_max_client_streams_bidi(conn.?, 4096);
    for (0..512) |i| try std.testing.expect(openStream(conn.?, i) >= 0);
    for (0..256) |i| {
        const id: i64 = @intCast((i * 2 + 1) * 4);
        try std.testing.expectEqual(0, h3.conn_close_stream(conn.?, id, h3.c.NGHTTP3_H3_REQUEST_CANCELLED));
        try std.testing.expectEqual(h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND, h3.conn_close_stream(conn.?, id, h3.c.NGHTTP3_H3_REQUEST_CANCELLED));
    }
    for (0..128) |i| {
        try std.testing.expectEqual(0, h3.conn_close_stream(conn.?, @intCast(i * 8), h3.c.NGHTTP3_H3_REQUEST_CANCELLED));
    }
    for (128..256) |i| {
        try std.testing.expectEqual(0, h3.conn_close_stream(conn.?, @intCast(i * 8), h3.c.NGHTTP3_H3_REQUEST_CANCELLED));
    }
    try std.testing.expect(openStream(conn.?, 1024) >= 0);
    try std.testing.expectEqual(h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND, h3.conn_close_stream(conn.?, 4, h3.c.NGHTTP3_H3_REQUEST_CANCELLED));
    try std.testing.expectEqual(0, h3.conn_close_stream(conn.?, 4096, h3.c.NGHTTP3_H3_REQUEST_CANCELLED));
    for (2048..2176) |i| try std.testing.expect(openStream(conn.?, i) >= 0);
    try std.testing.expect(memory.live_bytes > 0);
    h3.conn_del(conn.?);
    conn = null;
    try std.testing.expectEqual(0, memory.live_bytes);
}

test "native H3 index allocation failures release all published and unpublished streams" {
    var failures: usize = 0;
    for (0..96) |fail_after| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var memory: NativeMemory = .{ .allocator = arena.allocator(), .fail_after = fail_after };
        const api = memory.api();
        var conn: ?*h3.Connection = null;
        defer if (conn) |value| h3.conn_del(value);
        const rv = newConnection(&api, &conn);
        if (rv != 0) {
            try std.testing.expectEqual(h3.c.NGHTTP3_ERR_NOMEM, rv);
            failures += 1;
        } else {
            h3.conn_set_max_client_streams_bidi(conn.?, 4096);
            for (0..128) |i| {
                const read = openStream(conn.?, i);
                if (read < 0) {
                    try std.testing.expectEqual(h3.c.NGHTTP3_ERR_NOMEM, read);
                    failures += 1;
                    break;
                }
            }
            h3.conn_del(conn.?);
            conn = null;
        }
        try std.testing.expectEqual(0, memory.live_bytes);
    }
    try std.testing.expect(failures > 0);
}

fn priority(conn: *h3.Connection, stream_id: u16) isize {
    const frame = [_]u8{ 0x80, 0x0f, 0x07, 0, 5, 0x40 | @as(u8, @intCast(stream_id >> 8)), @truncate(stream_id), 'u', '=', '0' };
    return h3.conn_read_stream2(conn, 2, &frame, frame.len, 0, 0);
}

fn streamPriority(conn: *h3.Connection, stream_id: i64, dest: *h3.c.nghttp3_pri) c_int {
    return h3.c.nghttp3_conn_get_stream_priority2_versioned(conn, h3.c.NGHTTP3_PRI_VERSION, dest, stream_id);
}

test "native H3 priority hints cannot create unadmitted request streams" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var memory: NativeMemory = .{ .allocator = arena.allocator() };
    const api = memory.api();
    var conn: ?*h3.Connection = null;
    try std.testing.expectEqual(0, newConnection(&api, &conn));
    defer if (conn) |value| h3.conn_del(value);
    h3.conn_set_max_client_streams_bidi(conn.?, 512);
    const control = [_]u8{ 0, 4, 0 };
    try std.testing.expectEqual(3, h3.conn_read_stream2(conn.?, 2, &control, control.len, 0, 0));
    try std.testing.expect(priority(conn.?, 0) >= 0);
    var pri: h3.c.nghttp3_pri = undefined;
    try std.testing.expectEqual(h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND, streamPriority(conn.?, 0, &pri));
    const retained = memory.live_bytes;
    const calls = memory.calls;
    memory.fail_after = calls;
    for (1..512) |i| {
        const stream_id: u16 = @intCast(i * 4);
        try std.testing.expect(priority(conn.?, stream_id) >= 0);
        try std.testing.expectEqual(h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND, streamPriority(conn.?, stream_id, &pri));
    }
    try std.testing.expectEqual(calls, memory.calls);
    try std.testing.expectEqual(retained, memory.live_bytes);
    memory.fail_after = std.math.maxInt(usize);
    try std.testing.expect(openStream(conn.?, 0) >= 0);
    try std.testing.expectEqual(0, streamPriority(conn.?, 0, &pri));
    try std.testing.expectEqual(@as(u32, h3.c.NGHTTP3_DEFAULT_URGENCY), pri.urgency);
    try std.testing.expect(priority(conn.?, 0) >= 0);
    try std.testing.expectEqual(0, streamPriority(conn.?, 0, &pri));
    try std.testing.expectEqual(0, pri.urgency);
    pri = .{ .urgency = 5, .inc = 0 };
    try std.testing.expectEqual(0, h3.c.nghttp3_conn_set_server_stream_priority_versioned(conn.?, 0, h3.c.NGHTTP3_PRI_VERSION, &pri));
    try std.testing.expect(priority(conn.?, 0) >= 0);
    try std.testing.expectEqual(0, streamPriority(conn.?, 0, &pri));
    try std.testing.expectEqual(5, pri.urgency);
    try std.testing.expectEqual(0, h3.conn_close_stream(conn.?, 0, h3.c.NGHTTP3_H3_REQUEST_CANCELLED));
    try std.testing.expect(priority(conn.?, 0) >= 0);
    try std.testing.expectEqual(h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND, streamPriority(conn.?, 0, &pri));
    h3.conn_del(conn.?);
    conn = null;
    try std.testing.expectEqual(0, memory.live_bytes);
}

test "native H3 unopened priority hints retain stream ID validation" {
    for ([_]u16{ 2, 2048 }) |stream_id| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var memory: NativeMemory = .{ .allocator = arena.allocator() };
        const api = memory.api();
        var conn: ?*h3.Connection = null;
        try std.testing.expectEqual(0, newConnection(&api, &conn));
        defer if (conn) |value| h3.conn_del(value);
        h3.conn_set_max_client_streams_bidi(conn.?, 512);
        const control = [_]u8{ 0, 4, 0 };
        try std.testing.expectEqual(3, h3.conn_read_stream2(conn.?, 2, &control, control.len, 0, 0));
        try std.testing.expectEqual(h3.c.NGHTTP3_ERR_H3_ID_ERROR, priority(conn.?, stream_id));
        h3.conn_del(conn.?);
        conn = null;
        try std.testing.expectEqual(0, memory.live_bytes);
    }
}

test "native H3 control output allocation failures release unregistered chunks" {
    var failures: usize = 0;
    var fail_after: usize = 0;
    while (true) : (fail_after += 1) {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var memory: NativeMemory = .{ .allocator = arena.allocator(), .fail_after = fail_after };
        const api = memory.api();
        var conn: ?*h3.Connection = null;
        defer if (conn) |value| h3.conn_del(value);
        var result: isize = newConnection(&api, &conn);
        if (result == 0) result = h3.conn_bind_control_stream(conn.?, 3);
        if (result == 0) {
            var stream_id: i64 = -1;
            var fin: c_int = 0;
            var vectors: [16]h3.Vec = undefined;
            result = h3.conn_writev_stream(conn.?, &stream_id, &fin, &vectors, vectors.len);
            if (result >= 0) {
                try std.testing.expect(result > 0);
                try std.testing.expectEqual(3, stream_id);
                try std.testing.expectEqual(0, fin);
            }
        }
        if (conn) |value| h3.conn_del(value);
        conn = null;
        try std.testing.expectEqual(0, memory.live_bytes);
        if (result >= 0) break;
        try std.testing.expectEqual(h3.c.NGHTTP3_ERR_NOMEM, result);
        failures += 1;
    }
    try std.testing.expect(failures > 0);
}
