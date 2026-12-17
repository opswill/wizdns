// Verify failed compression cannot displace a complete archive after restart.
const std = @import("std");
const wizdns = @import("wizdns");
const Logger = wizdns.observability.logger.Logger;
const rotation = wizdns.internals.observability.logger_rotation;
const tmpdir = @import("../../support/core/tmpdir.zig");

fn failWrite(_: ?*anyopaque, _: std.Io.File, _: []const u8, _: []const []const u8, _: usize, _: u64) std.Io.File.WritePositionalError!usize {
    return error.NoSpaceLeft;
}

fn failArchiveDelete(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8) std.Io.Dir.DeleteFileError!void {
    if (std.mem.endsWith(u8, path, ".gz") or std.mem.endsWith(u8, path, ".tmp")) return error.AccessDenied;
    return std.testing.io.vtable.dirDeleteFile(userdata, dir, path);
}

test "logger rotation: incomplete gzip does not replace complete log on restart" {
    var dir = tmpdir.Tmp.init();
    defer dir.deinit();
    const path = try dir.pathAlloc(std.testing.allocator, "compress.log");
    defer std.testing.allocator.free(path);
    const content = "complete original log";
    try tmpdir.writeFile(dir.dir(), "compress.log", content);
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = failWrite;
    vtable.dirDeleteFile = failArchiveDelete;
    const io = std.Io{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    {
        const logger = try Logger.init(io, std.testing.allocator, .err, path, .{ .max_size_mb = 1, .max_files = 1 });
        defer logger.deinit();
        logger.rotate.?.max_size_bytes = 1;
        rotation.rotateIfNeeded(logger, 1);
        try std.testing.expectEqual(@as(usize, 1), logger.archive_files.items.len);
    }
    const restarted = try Logger.init(std.testing.io, std.testing.allocator, .err, path, .{ .max_size_mb = 1, .max_files = 1 });
    defer restarted.deinit();
    try std.testing.expectEqual(@as(usize, 1), restarted.archive_files.items.len);
    const archive_path = restarted.archive_files.items[0];
    try std.testing.expect(!std.mem.endsWith(u8, archive_path, ".gz"));
    const restored = try wizdns.platform.compat.fs.readFileAlloc(std.testing.io, std.testing.allocator, archive_path, 1024);
    defer std.testing.allocator.free(restored);
    try std.testing.expectEqualStrings(content, restored);
}
