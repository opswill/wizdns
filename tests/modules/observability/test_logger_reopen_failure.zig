// Verify rotation reopen failures preserve the old log and report sink loss.
const std = @import("std");
const Logger = @import("wizdns").observability.logger.Logger;
const tmpdir = @import("../../support/core/tmpdir.zig");

const ReopenFailure = struct {
    var attempts: usize = 0;

    fn create(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
        attempts += 1;
        if (attempts > 1) return error.AccessDenied;
        return std.testing.io.vtable.dirCreateFile(userdata, dir, path, options);
    }
};

test "logger rotation: failed reopen reports sink loss and preserves original file" {
    var dir = tmpdir.Tmp.init();
    defer dir.deinit();
    const path = try dir.pathAlloc(std.testing.allocator, "reopen.log");
    defer std.testing.allocator.free(path);
    {
        var file = try dir.dir().createFile(std.testing.io, "reopen.log", .{});
        defer file.close(std.testing.io);
        try file.writePositionalAll(std.testing.io, "original log", 0);
        try file.setLength(std.testing.io, 1024 * 1024);
    }
    ReopenFailure.attempts = 0;
    var vtable = std.testing.io.vtable.*;
    vtable.dirCreateFile = ReopenFailure.create;
    const io = std.Io{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    const logger = try Logger.init(io, std.testing.allocator, .info, path, .{ .max_size_mb = 1 });
    defer logger.deinit();
    try std.testing.expectEqual(@as(usize, 3), ReopenFailure.attempts);
    try std.testing.expect(logger.file == null);
    try std.testing.expectEqual(@as(u64, 2), logger.sink_write_error_total.load(.monotonic));
    var restored = try dir.dir().openFile(std.testing.io, "reopen.log", .{});
    defer restored.close(std.testing.io);
    var prefix: [12]u8 = undefined;
    try std.testing.expectEqual(prefix.len, try restored.readPositionalAll(std.testing.io, &prefix, 0));
    try std.testing.expectEqualStrings("original log", &prefix);
}
