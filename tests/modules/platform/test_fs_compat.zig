// Platform fs compat tests.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const compat_fs = wizdns.platform.compat.fs;

test "platform.fs: create read rename delete roundtrip works with absolute paths" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const root_path = try tmp.rootPathAlloc(std.testing.allocator);
    defer std.testing.allocator.free(root_path);

    const nested_dir = try std.Io.Dir.path.join(std.testing.allocator, &.{ root_path, "nested", "dir" });
    defer std.testing.allocator.free(nested_dir);
    try compat_fs.createDirPath(std.testing.io, nested_dir);

    const src_path = try std.Io.Dir.path.join(std.testing.allocator, &.{ nested_dir, "value.txt" });
    defer std.testing.allocator.free(src_path);
    {
        var file = try compat_fs.createFile(std.testing.io, src_path, .{});
        defer file.close(std.testing.io);
        try file.writeStreamingAll(std.testing.io, "fs-compat");
    }

    const contents = try compat_fs.readFileAlloc(std.testing.io, std.testing.allocator, src_path, 128);
    defer std.testing.allocator.free(contents);
    try std.testing.expectEqualStrings("fs-compat", contents);

    const dst_path = try std.Io.Dir.path.join(std.testing.allocator, &.{ nested_dir, "renamed.txt" });
    defer std.testing.allocator.free(dst_path);
    try compat_fs.renameFile(std.testing.io, src_path, dst_path);

    {
        var reopened = try compat_fs.openFile(std.testing.io, dst_path, .{});
        defer reopened.close(std.testing.io);
        const stat = try reopened.stat(std.testing.io);
        try std.testing.expectEqual(@as(u64, 9), stat.size);
    }

    try compat_fs.deleteFile(std.testing.io, dst_path);
    try std.testing.expectError(error.FileNotFound, compat_fs.openFile(std.testing.io, dst_path, .{}));
}

test "platform.fs: readFileAlloc enforces zero byte limit" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const root_path = try tmp.rootPathAlloc(std.testing.allocator);
    defer std.testing.allocator.free(root_path);

    const empty_path = try std.Io.Dir.path.join(std.testing.allocator, &.{ root_path, "empty.txt" });
    defer std.testing.allocator.free(empty_path);
    var empty_file = try compat_fs.createFile(std.testing.io, empty_path, .{});
    empty_file.close(std.testing.io);

    const empty = try compat_fs.readFileAlloc(std.testing.io, std.testing.allocator, empty_path, 0);
    defer std.testing.allocator.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);

    const nonempty_path = try std.Io.Dir.path.join(std.testing.allocator, &.{ root_path, "nonempty.txt" });
    defer std.testing.allocator.free(nonempty_path);
    {
        var nonempty_file = try compat_fs.createFile(std.testing.io, nonempty_path, .{});
        defer nonempty_file.close(std.testing.io);
        try nonempty_file.writeStreamingAll(std.testing.io, "x");
    }

    try std.testing.expectError(error.FileTooBig, compat_fs.readFileAlloc(std.testing.io, std.testing.allocator, nonempty_path, 0));
}

test "platform.fs: exact file capacity does not require a second allocation" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const path = try tmp.pathAlloc(std.testing.allocator, "exact.bin");
    defer std.testing.allocator.free(path);
    const content = @as([8192]u8, @splat(0x5a));
    {
        var file = try compat_fs.createFile(std.testing.io, path, .{});
        defer file.close(std.testing.io);
        try file.writeStreamingAll(std.testing.io, &content);
    }
    var storage: [content.len]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    const result = try compat_fs.readFileAlloc(std.testing.io, fixed.allocator(), path, content.len * 2);
    defer fixed.allocator().free(result);
    try std.testing.expectEqualSlices(u8, &content, result);
}

fn staleFileLength(_: ?*anyopaque, _: std.Io.File) std.Io.File.LengthError!u64 {
    return 0;
}

fn readAndRelease(allocator: std.mem.Allocator, io: std.Io, path: []const u8, expected: []const u8) !void {
    const result = try compat_fs.readFileAlloc(io, allocator, path, expected.len);
    defer allocator.free(result);
    try std.testing.expectEqualSlices(u8, expected, result);
}

test "platform.fs: stale length metadata neither truncates input nor bypasses limits" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const path = try tmp.pathAlloc(std.testing.allocator, "growing.bin");
    defer std.testing.allocator.free(path);
    var content: [8192]u8 = undefined;
    for (&content, 0..) |*byte, index| byte.* = @intCast(index % 251);
    {
        var file = try compat_fs.createFile(std.testing.io, path, .{});
        defer file.close(std.testing.io);
        try file.writeStreamingAll(std.testing.io, &content);
    }
    var vtable = std.testing.io.vtable.*;
    vtable.fileLength = staleFileLength;
    var io = std.testing.io;
    io.vtable = &vtable;
    const result = try compat_fs.readFileAlloc(io, std.testing.allocator, path, content.len);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualSlices(u8, &content, result);
    for ([_]usize{ 0, 4096, content.len - 1 }) |limit| {
        try std.testing.expectError(error.FileTooBig, compat_fs.readFileAlloc(io, std.testing.allocator, path, limit));
    }
    try std.testing.checkAllAllocationFailures(std.testing.allocator, readAndRelease, .{ io, path, &content });
}
