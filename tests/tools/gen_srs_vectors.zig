// Generates and round-trip checks SRS regression vectors using Zig's zlib codec.
const std = @import("std");
pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    var stdout = std.Io.File.stdout().writer(init.io, &.{});
    const out = &stdout.interface;
    try out.writeAll("# SRS test vectors\n");
    const vectors = [_]struct { name: []const u8, hex: []const u8 }{
        .{ .name = "logical_true", .hex = "0101000000" },
        .{ .name = "logical_false", .hex = "0101000001" },
        .{ .name = "unsupported_invert_true", .hex = "010013ff01" },
        .{ .name = "domain_only_invert_true", .hex = "01000301076578616d706c65ff01" },
        .{ .name = "nested_logical_unsupported_negative", .hex = "010100020101010013ff010000ff0000" },
        .{ .name = "nested_logical_supported_positive", .hex = "01010102010101000301076578616d706c65ff00000013ff0100" },
        .{ .name = "flat_regex_srs", .hex = "01000401115e72656765785b2e5d6578616d706c6524ff00" },
        .{ .name = "flat_addr_srs", .hex = "01000601000000000000000104010203040401020304ff00" },
    };
    for (vectors) |vector| {
        const payload = try std.fmt.hexToBytes(try a.alloc(u8, vector.hex.len / 2), vector.hex);
        var compressed: std.Io.Writer.Allocating = try .initCapacity(a, 1024);
        try compressed.writer.writeAll("SRS\x01");
        var window: [std.compress.flate.max_window_len]u8 = undefined;
        var compressor = try std.compress.flate.Compress.init(&compressed.writer, &window, .zlib, .best);
        try compressor.writer.writeAll(payload);
        try compressor.finish();
        var input: std.Io.Reader = .fixed(compressed.written()[4..]);
        var decoder = std.compress.flate.Decompress.init(&input, .zlib, &window);
        const decoded = try decoder.reader.allocRemaining(a, .limited(1024));
        if (!std.mem.eql(u8, payload, decoded)) return error.RoundTripMismatch;
        try out.print("{s}:\n  len={d}\n  [", .{ vector.name, compressed.written().len });
        for (compressed.written(), 0..) |byte, i| try out.print("{s}0x{X:0>2}", .{ if (i == 0) "" else ", ", byte });
        try out.writeAll("]\n\n");
    }
}
