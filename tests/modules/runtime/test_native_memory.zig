// Native allocator quotas preserve C ownership, moving resize overlap and shared-owner bounds.
const std = @import("std");
const wizdns = @import("wizdns");
const Memory = wizdns.internals.runtime.native_memory.Memory;

fn bytes(ptr: *anyopaque, len: usize) []u8 {
    return @as([*]u8, @ptrCast(ptr))[0..len];
}

test "native memory quota rejects overflow and returns released shared bytes" {
    var memory: Memory = undefined;
    memory.init(std.testing.allocator, 256);
    defer memory.deinit();
    const api = &memory.api;
    const first = api.calloc.?(8, 16, api.user_data) orelse return error.OutOfMemory;
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(first) % @alignOf(wizdns.platform.bindings.quic.c.max_align_t));
    try std.testing.expectEqualSlices(u8, &@as([128]u8, @splat(0)), bytes(first, 128));
    const used = memory.used_bytes.load(.monotonic);
    try std.testing.expect(used > 128 and used <= 256);
    try std.testing.expect(api.malloc.?(128, api.user_data) == null);
    try std.testing.expect(api.malloc.?(std.math.maxInt(usize), api.user_data) == null);
    try std.testing.expect(api.calloc.?(std.math.maxInt(usize), 2, api.user_data) == null);
    try std.testing.expectEqual(used, memory.used_bytes.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), memory.rejected.load(.monotonic));
    api.free.?(first, api.user_data);
    const next = api.malloc.?(128, api.user_data) orelse return error.OutOfMemory;
    api.free.?(next, api.user_data);
    api.free.?(null, api.user_data);
    try std.testing.expectEqual(@as(usize, 0), memory.used_bytes.load(.monotonic));
}

test "native moving resize preserves old allocation on quota and backing failure" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
    var memory: Memory = undefined;
    memory.init(failing.allocator(), 320);
    defer memory.deinit();
    const api = &memory.api;
    var ptr = api.malloc.?(64, api.user_data) orelse return error.OutOfMemory;
    @memset(bytes(ptr, 64), 0x5a);
    const before = memory.used_bytes.load(.monotonic);
    failing.fail_index = failing.alloc_index;
    try std.testing.expect(api.realloc.?(ptr, 96, api.user_data) == null);
    try std.testing.expectEqual(before, memory.used_bytes.load(.monotonic));
    try std.testing.expectEqualSlices(u8, &@as([64]u8, @splat(0x5a)), bytes(ptr, 64));
    failing.fail_index = std.math.maxInt(usize);
    // The final allocation fits 160 bytes, but its moving copy must also hold the old block.
    memory.limit_bytes = 160;
    try std.testing.expect(api.realloc.?(ptr, 96, api.user_data) == null);
    try std.testing.expectEqual(before, memory.used_bytes.load(.monotonic));
    memory.limit_bytes = 320;
    ptr = api.realloc.?(ptr, 128, api.user_data) orelse return error.OutOfMemory;
    try std.testing.expectEqualSlices(u8, &@as([64]u8, @splat(0x5a)), bytes(ptr, 64));
    ptr = api.realloc.?(ptr, 8, api.user_data) orelse return error.OutOfMemory;
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0x5a)), bytes(ptr, 8));
    try std.testing.expect(api.realloc.?(ptr, 0, api.user_data) == null);
    try std.testing.expectEqual(@as(usize, 0), memory.used_bytes.load(.monotonic));
    ptr = api.realloc.?(null, 16, api.user_data) orelse return error.OutOfMemory;
    api.free.?(ptr, api.user_data);
}

test "native allocation failure rolls back bytes and domain sizes are checked" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var memory: Memory = undefined;
    memory.init(failing.allocator(), 128);
    defer memory.deinit();
    try std.testing.expect(memory.api.malloc.?(64, memory.api.user_data) == null);
    try std.testing.expectEqual(@as(usize, 0), memory.used_bytes.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), memory.rejected.load(.monotonic));
    const runtime = wizdns.internals.transport.quic.runtime;
    try std.testing.expectError(error.InvalidCapacity, runtime.nativeMemoryBytes(0));
    try std.testing.expectError(error.Overflow, runtime.nativeMemoryBytes(std.math.maxInt(usize)));
    try std.testing.expectEqual(try runtime.nativeMemoryBytes(2) - try runtime.nativeMemoryBytes(1), try runtime.nativeMemoryBytes(3) - try runtime.nativeMemoryBytes(2));
}

test "native allocator owners borrow the whole quota without worker slices" {
    const Worker = struct {
        memory: *Memory,
        start: *std.Io.Event,
        successes: usize = 0,
        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            const api = &self.memory.api;
            for (0..200) |_| {
                const ptr = api.malloc.?(64, api.user_data) orelse continue;
                std.debug.assert(self.memory.used_bytes.load(.monotonic) <= 128);
                self.successes += 1;
                api.free.?(ptr, api.user_data);
            }
        }
    };
    var memory: Memory = undefined;
    memory.init(std.testing.allocator, 128);
    defer memory.deinit();
    var start: std.Io.Event = .unset;
    var workers: [8]Worker = undefined;
    var threads: [8]std.Thread = undefined;
    var started: usize = 0;
    defer {
        start.set(std.testing.io);
        for (threads[0..started]) |thread| thread.join();
    }
    for (&workers, &threads) |*worker, *thread| {
        worker.* = .{ .memory = &memory, .start = &start };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        started += 1;
    }
    start.set(std.testing.io);
    for (threads) |thread| thread.join();
    started = 0;
    var total: usize = 0;
    for (workers) |worker| total += worker.successes;
    try std.testing.expect(total != 0);
    try std.testing.expectEqual(@as(usize, 0), memory.used_bytes.load(.monotonic));
}

fn newHttp3(memory: *Memory, conn: *?*wizdns.platform.bindings.http3.Connection) c_int {
    const h3 = wizdns.platform.bindings.http3;
    const callbacks = std.mem.zeroes(h3.ConnectionCallbacks);
    var settings: h3.ConnectionSettings = undefined;
    h3.settings_default(&settings);
    return h3.c.nghttp3_conn_server_new(conn, &callbacks, &settings, &memory.http3_api, null);
}

test "native H3 cancellation output shares the QUIC byte lease until protocol destruction" {
    const h3 = wizdns.platform.bindings.http3;
    var memory: Memory = undefined;
    memory.init(std.testing.allocator, 16 * 1024);
    defer memory.deinit();
    const held = memory.api.malloc.?(1024, memory.api.user_data) orelse return error.OutOfMemory;
    var held_owned = true;
    defer if (held_owned) memory.api.free.?(held, memory.api.user_data);
    const held_bytes = memory.used_bytes.load(.monotonic);
    var conn: ?*h3.Connection = null;
    try std.testing.expectEqual(0, newHttp3(&memory, &conn));
    defer if (conn) |value| h3.conn_del(value);
    try std.testing.expectEqual(0, h3.conn_bind_control_stream(conn.?, 3));
    try std.testing.expectEqual(0, h3.conn_bind_qpack_streams(conn.?, 7, 11));
    h3.conn_set_max_client_streams_bidi(conn.?, 65536);
    while (true) {
        var stream_id: i64 = -1;
        var fin: c_int = 0;
        var vectors: [16]h3.Vec = undefined;
        const count = h3.conn_writev_stream(conn.?, &stream_id, &fin, &vectors, vectors.len);
        try std.testing.expect(count >= 0);
        if (count == 0) break;
        var length: usize = 0;
        for (vectors[0..@intCast(count)]) |vector| length += vector.len;
        try std.testing.expectEqual(0, h3.conn_add_write_offset(conn.?, stream_id, length));
        try std.testing.expectEqual(0, h3.conn_add_ack_offset(conn.?, stream_id, length));
    }
    var stream_id: i64 = 0;
    var result: isize = 0;
    while (result >= 0) : (stream_id += 4) {
        result = h3.conn_read_stream2(conn.?, stream_id, &.{}, 0, 0, 0);
        if (result < 0) break;
        result = h3.conn_shutdown_stream_read(conn.?, stream_id);
        if (result < 0) break;
        result = h3.conn_close_stream(conn.?, stream_id, h3.c.NGHTTP3_H3_REQUEST_CANCELLED);
        if (result < 0) break;
        var output: i64 = -1;
        var fin: c_int = 0;
        var vectors: [16]h3.Vec = undefined;
        // QUIC has not accepted these control bytes yet; keep the offered output borrowed.
        result = h3.conn_writev_stream(conn.?, &output, &fin, &vectors, vectors.len);
        if (result < 0) break;
        try std.testing.expect(result > 0);
        try std.testing.expectEqual(11, output);
        try std.testing.expect(memory.used_bytes.load(.monotonic) <= memory.limit_bytes);
    }
    try std.testing.expect(stream_id > 0);
    try std.testing.expectEqual(h3.c.NGHTTP3_ERR_NOMEM, result);
    try std.testing.expect(memory.rejected.load(.monotonic) > 0);
    h3.conn_del(conn.?);
    conn = null;
    try std.testing.expectEqual(held_bytes, memory.used_bytes.load(.monotonic));
    memory.api.free.?(held, memory.api.user_data);
    held_owned = false;
    try std.testing.expectEqual(0, memory.used_bytes.load(.monotonic));
    try std.testing.expectEqual(0, newHttp3(&memory, &conn));
    h3.conn_del(conn.?);
    conn = null;
    try std.testing.expectEqual(0, memory.used_bytes.load(.monotonic));
}
