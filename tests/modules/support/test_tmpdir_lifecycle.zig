// Verifies temporary test directories auto-clean on teardown and honor explicit preservation.
const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");

test "support tmpdir: deinitOwned removes directory by default" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    tmp.keep = false;
    const path = try tmp.rootPathAlloc(allocator);
    defer allocator.free(path);

    try tmpdir.writeFile(tmp.dir(), "nested/sample.log", "transient\n");
    tmp.deinitOwned(allocator, std.testing.io);

    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(std.testing.io, path, .{}));
}

test "support tmpdir: preserve retains files across deinit" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    const path = try tmp.rootPathAlloc(allocator);
    defer {
        std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
        allocator.free(path);
    }

    try tmpdir.writeFile(tmp.dir(), "output.log", "kept on failure\n");
    tmp.preserve();
    tmp.deinit();

    const file_path = try std.Io.Dir.path.join(allocator, &.{ path, "output.log" });
    defer allocator.free(file_path);
    const contents = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, file_path, allocator, .limited(1024));
    defer allocator.free(contents);
    try std.testing.expectEqualStrings("kept on failure\n", contents);
}
