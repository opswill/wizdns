// Safely deletes build, cache, dependency and release directories after validating boundaries.
const std = @import("std");
const builtin = @import("builtin");

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len < 2) return error.InvalidArguments;
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    const root = try cwd.realPathFileAlloc(io, ".", allocator);

    // Validate every destination before deleting any earlier entry.
    for (args[1..]) |path| {
        const resolved = cwd.realPathFileAlloc(io, path, allocator) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => continue,
            else => return err,
        };
        var ancestor: ?[]const u8 = root;
        while (ancestor) |parent| : (ancestor = std.Io.Dir.path.dirname(parent)) {
            const same = if (builtin.os.tag == .windows)
                std.ascii.eqlIgnoreCase(resolved, parent)
            else
                std.mem.eql(u8, resolved, parent);
            if (same) {
                std.debug.print("Refusing to delete checkout root or ancestor: {s}\n", .{path});
                return error.UnsafeCleanupPath;
            }
        }
    }

    for (args[1..]) |path| {
        try cwd.deleteTree(io, path);
    }
}
