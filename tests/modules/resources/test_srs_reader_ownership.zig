// SRS succinct-set input truncation and allocation rollback tests.
const std = @import("std");
const ti = @import("wizdns").internals;
const reader = ti.resources.format.sing_box_reader;

// A one-edge trie for "a": root has one child, and node 1 is a leaf.
const encoded = "\x00\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x02" ++
    "\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x06" ++ "\x01a";

fn readAndMatch(allocator: std.mem.Allocator) !void {
    var input: std.Io.Reader = .fixed(encoded);
    var matcher = ti.resources.query.matcher.DomainMatcher{
        .set = try reader.readSuccinctSet(allocator, &input),
    };
    defer matcher.deinit(allocator);
    try std.testing.expect(matcher.match("a"));
    try std.testing.expect(!matcher.match("b"));
}

test "srs reader releases partial succinct sets on allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, readAndMatch, .{});
}

test "srs reader releases partial succinct sets on truncated input" {
    for (0..encoded.len) |end| {
        var input: std.Io.Reader = .fixed(encoded[0..end]);
        try std.testing.expectError(error.EndOfStream, reader.readSuccinctSet(std.testing.allocator, &input));
    }
}

test "srs reader rejects malformed trie topology before publishing a matcher" {
    const invalid = [_][]const u8{
        "\x00\x00\x00\x00", // No root bitmap or leaf storage.
        "\x00\x00\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x06\x01a", // Missing leaves.
        "\x00\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x02\x00\x01a", // Missing bitmap.
        "\x00\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x02\x01" ++ &@as([8]u8, @splat('\x00')) ++ "\x01a", // Missing terminators.
        "\x00\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x02\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x05\x01a", // Root ends before its child is discovered.
        "\x00\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x02\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x07\x01a", // More nodes than edges.
        "\x00\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x02\x01" ++ &@as([7]u8, @splat('\x00')) ++ "\x02\x01a", // Unfinished child.
    };
    for (invalid) |bytes| {
        var input: std.Io.Reader = .fixed(bytes);
        var set = reader.readSuccinctSet(std.testing.allocator, &input) catch |err| {
            try std.testing.expectEqual(error.InvalidFormat, err);
            continue;
        };
        set.deinit(std.testing.allocator);
        return error.ExpectedInvalidFormat;
    }
}

test "srs reader accepts branching tries across bitmap word boundaries" {
    const allocator = std.testing.allocator;
    var original = (try ti.resources.index.domain_builder.buildMatcher(allocator, &.{
        "alpha.example", "beta.example", "service.internal", "long-label-for-bitmap-boundary.example",
    }, &.{"wild.example"})).?;
    defer original.deinit(allocator);
    try std.testing.expect(original.set.label_bitmap.len > 1);

    var output = std.Io.Writer.Allocating.init(allocator);
    defer output.deinit();
    const writer = &output.writer;
    try writer.writeByte(0);
    for ([_][]const u64{ original.set.leaves, original.set.label_bitmap }) |words| {
        try writer.writeLeb128(@as(u64, @intCast(words.len)));
        for (words) |word| try writer.writeInt(u64, word, .big);
    }
    try writer.writeLeb128(@as(u64, @intCast(original.set.labels.len)));
    try writer.writeAll(original.set.labels);
    var input: std.Io.Reader = .fixed(output.written());
    var loaded = ti.resources.query.matcher.DomainMatcher{ .set = try reader.readSuccinctSet(allocator, &input) };
    defer loaded.deinit(allocator);
    for ([_][]const u8{ "alpha.example", "beta.example", "service.internal", "long-label-for-bitmap-boundary.example", "api.wild.example", "absent.example" }, [_]bool{ true, true, true, true, true, false }) |name, expected| {
        try std.testing.expectEqual(expected, original.match(name));
        try std.testing.expectEqual(expected, loaded.match(name));
    }
}
