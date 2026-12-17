// Native QPACK length guards bound literal allocation before body or application header callbacks.
const std = @import("std");
const h3 = @import("wizdns").platform.bindings.http3;
const Memory = @import("../../../support/transport/http3_memory.zig").Memory;

const Literal = struct { instruction: []const u8, encoder_instruction: []const u8, oversized: bool };

const literals = [_]Literal{
    .{ .instruction = &.{ 0x27, 0xf9, 1 }, .encoder_instruction = &.{ 0x5f, 0xe1, 1 }, .oversized = false }, // name: 256 bytes
    .{ .instruction = &.{ 0x27, 0xfa, 1 }, .encoder_instruction = &.{ 0x5f, 0xe2, 1 }, .oversized = true }, // name: 257 bytes
    .{ .instruction = &.{ 0x2f, 0x99, 1 }, .encoder_instruction = &.{ 0x7f, 0x81, 1 }, .oversized = false }, // Huffman name: 160 encoded bytes
    .{ .instruction = &.{ 0x2f, 0xf9, 1 }, .encoder_instruction = &.{ 0x7f, 0xe1, 1 }, .oversized = true }, // Huffman name: 256 encoded bytes
    .{ .instruction = &.{ 0x50, 0x7f, 0x81, 0xff, 3 }, .encoder_instruction = &.{ 0xc0, 0x7f, 0x81, 0xff, 3 }, .oversized = false }, // value: 65536 bytes
    .{ .instruction = &.{ 0x50, 0x7f, 0x82, 0xff, 3 }, .encoder_instruction = &.{ 0xc0, 0x7f, 0x82, 0xff, 3 }, .oversized = true }, // value: 65537 bytes
    .{ .instruction = &.{ 0x50, 0xff, 0x81, 0xbf, 2 }, .encoder_instruction = &.{ 0xc0, 0xff, 0x81, 0xbf, 2 }, .oversized = false }, // Huffman value: 40960 encoded bytes
    .{ .instruction = &.{ 0x50, 0xff, 0x81, 0xff, 3 }, .encoder_instruction = &.{ 0xc0, 0xff, 0x81, 0xff, 3 }, .oversized = true }, // Huffman value: 65536 encoded bytes
};

fn connection(api: *const h3.c.nghttp3_mem) !*h3.Connection {
    const callbacks = std.mem.zeroes(h3.ConnectionCallbacks);
    var settings: h3.ConnectionSettings = undefined;
    h3.settings_default(&settings);
    settings.qpack_max_dtable_capacity = 0;
    settings.qpack_blocked_streams = 0;
    var conn: ?*h3.Connection = null;
    try std.testing.expectEqual(0, h3.c.nghttp3_conn_server_new(&conn, &callbacks, &settings, api, null));
    h3.conn_set_max_client_streams_bidi(conn.?, 1);
    return conn.?;
}

fn checkLiterals(encoder: bool) !void {
    for (literals) |literal| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var memory: Memory = .{ .allocator = arena.allocator() };
        const api = memory.api();
        var conn: ?*h3.Connection = try connection(&api);
        defer if (conn) |value| h3.conn_del(value);
        const stream_id: i64 = if (encoder) 2 else 0;
        const initial: []const u8 = if (encoder) &.{2} else &.{};
        try std.testing.expect(h3.conn_read_stream2(conn.?, stream_id, initial.ptr, initial.len, 0, 0) >= 0);
        const calls = memory.calls;
        const bytes = memory.live_bytes;
        if (literal.oversized) memory.fail_after = calls;
        // An incomplete 128 KiB HEADERS frame keeps valid boundary literals waiting for payload.
        var packet: [12]u8 = undefined;
        packet[0..7].* = .{ 1, 0x80, 2, 0, 0, 0, 0 };
        @memcpy(packet[7..][0..literal.instruction.len], literal.instruction);
        const encoded = if (encoder) literal.encoder_instruction else packet[0 .. literal.instruction.len + 7];
        const result = h3.conn_read_stream2(conn.?, stream_id, encoded.ptr, encoded.len, 0, 0);
        if (literal.oversized) {
            try std.testing.expectEqual(h3.c.NGHTTP3_ERR_QPACK_HEADER_TOO_LARGE, result);
            try std.testing.expectEqual(calls, memory.calls);
            try std.testing.expectEqual(bytes, memory.live_bytes);
        } else {
            try std.testing.expect(result >= 0);
            try std.testing.expectEqual(calls + 1, memory.calls);
            try std.testing.expect(memory.live_bytes > bytes);
        }
        h3.conn_del(conn.?);
        conn = null;
        try std.testing.expectEqual(0, memory.live_bytes);
    }
}

test "native H3 QPACK literals reject oversized raw and Huffman lengths before allocation" {
    try checkLiterals(false);
}

test "native H3 QPACK encoder instructions retain literal guards with a zero dynamic table" {
    try checkLiterals(true);
}
