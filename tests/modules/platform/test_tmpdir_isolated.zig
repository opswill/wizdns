// Platform tmpdir isolated tests.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const fs = @import("wizdns").platform.compat.fs;

test "tmpdir: writes are isolated" {
    var first = tmpdir.Tmp.init();
    defer first.deinit();
    var second = tmpdir.Tmp.init();
    defer second.deinit();
    try tmpdir.writeFile(first.dir(), "a.txt", "hello");
    try tmpdir.writeFile(second.dir(), "a.txt", "other");
    for ([_]*tmpdir.Tmp{ &first, &second }, [_][]const u8{ "hello", "other" }) |tmp, expected| {
        const path = try tmp.pathAlloc(std.testing.allocator, "a.txt");
        defer std.testing.allocator.free(path);
        const got = try fs.readFileAlloc(std.testing.io, std.testing.allocator, path, expected.len);
        defer std.testing.allocator.free(got);
        try std.testing.expectEqualStrings(expected, got);
    }
}
