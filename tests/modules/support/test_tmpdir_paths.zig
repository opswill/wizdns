// Test support for tmpdir paths.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const fs = @import("wizdns").platform.compat.fs;

test "support tmpdir resolves root and child paths" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    try tmpdir.writeFile(tmp.dir(), "nested.txt", "ok");

    const root_path = try tmp.rootPathAlloc(std.testing.allocator);
    defer std.testing.allocator.free(root_path);

    const child_path = try tmp.pathAlloc(std.testing.allocator, "nested.txt");
    defer std.testing.allocator.free(child_path);

    try std.testing.expect(std.Io.Dir.path.isAbsolute(root_path));
    const empty_path = try tmp.pathAlloc(std.testing.allocator, "");
    defer std.testing.allocator.free(empty_path);
    try std.testing.expectEqualStrings(root_path, empty_path);
    const contents = try fs.readFileAlloc(std.testing.io, std.testing.allocator, child_path, 2);
    defer std.testing.allocator.free(contents);
    try std.testing.expectEqualStrings("ok", contents);
}

test "support tmpdir canonicalizes a symlink temporary base" {
    if (@import("builtin").os.tag == .windows) return @import("../../support/core/skip.zig").withReason("symlink temporary-base regression requires POSIX environment blocks");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var base = tmpdir.Tmp.init();
    defer base.deinit();
    try base.dir().symLink(std.testing.io, ".", "alias", .{ .is_directory = true });
    var environment = try std.testing.environ.createMap(allocator);
    try environment.put("WIZDNS_TEST_TMPDIR", try base.pathAlloc(allocator, "alias"));
    var tmp = try tmpdir.Tmp.initOwned(allocator, std.testing.io, .{ .block = try environment.createPosixBlock(allocator, .{}) });
    defer tmp.deinitOwned(allocator, std.testing.io);
    const canonical = try tmp.dir().realPathFileAlloc(std.testing.io, ".", allocator);
    try std.testing.expectEqualStrings(canonical, tmp.path);
}
