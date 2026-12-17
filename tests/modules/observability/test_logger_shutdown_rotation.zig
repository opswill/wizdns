// Verify shutdown closes the final log file when its own message rotates it.
const std = @import("std");
const Logger = @import("wizdns").observability.logger.Logger;
const tmpdir = @import("../../support/core/tmpdir.zig");

const CloseTracker = struct {
    var original: ?std.Io.File = null;
    var replacement: ?std.Io.File = null;
    var original_closes: usize = 0;
    var replacement_closes: usize = 0;
    var active_path: []const u8 = "";

    fn create(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
        const file = try std.testing.io.vtable.dirCreateFile(userdata, dir, path, options);
        if (original != null and std.mem.eql(u8, path, active_path)) replacement = file;
        return file;
    }

    fn close(userdata: ?*anyopaque, files: []const std.Io.File) void {
        for (files) |file| {
            if (original) |old| {
                if (file.handle == old.handle) {
                    original_closes += 1;
                    // Keep this handle occupied so reopening cannot conceal a stale close.
                    continue;
                }
            }
            if (replacement) |current| {
                if (file.handle == current.handle) {
                    replacement_closes += 1;
                    if (replacement_closes > 1) continue;
                }
            }
            std.testing.io.vtable.fileClose(userdata, &.{file});
        }
    }
};

test "logger shutdown: rotation closes the replacement file exactly once" {
    var dir = tmpdir.Tmp.init();
    defer dir.deinit();
    const path = try dir.pathAlloc(std.testing.allocator, "shutdown.log");
    defer std.testing.allocator.free(path);
    try tmpdir.writeFile(dir.dir(), "shutdown.log", "previous log");
    CloseTracker.original = null;
    CloseTracker.replacement = null;
    CloseTracker.original_closes = 0;
    CloseTracker.replacement_closes = 0;
    CloseTracker.active_path = path;
    var vtable = std.testing.io.vtable.*;
    vtable.dirCreateFile = CloseTracker.create;
    vtable.fileClose = CloseTracker.close;
    const io = std.Io{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    const logger = try Logger.init(io, std.testing.allocator, .err, path, .{ .max_size_mb = 1 });
    CloseTracker.original = logger.file;
    defer {
        CloseTracker.original.?.close(std.testing.io);
        if (CloseTracker.replacement) |file| {
            if (CloseTracker.replacement_closes == 0) file.close(std.testing.io);
        }
        CloseTracker.original = null;
        CloseTracker.replacement = null;
    }
    logger.level = .info;
    logger.rotate.?.max_size_bytes = 1;
    logger.deinit();
    try std.testing.expect(CloseTracker.replacement != null);
    try std.testing.expectEqual(@as(usize, 1), CloseTracker.original_closes);
    try std.testing.expectEqual(@as(usize, 1), CloseTracker.replacement_closes);
}
