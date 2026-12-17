// Records local SDK downloads and gates manifest transfer for concurrent preparation tests.
const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var source: ?[]const u8 = null;
    var destination: ?[]const u8 = null;
    for (args, 0..) |arg, i| {
        if (std.mem.startsWith(u8, arg, "file://")) {
            const uri = try std.Uri.parse(arg);
            const path = try uri.path.toRawMaybeAlloc(init.arena.allocator());
            // File URIs prefix drive-letter paths with a slash.
            source = if (path.len >= 4 and path[0] == '/' and std.ascii.isAlphabetic(path[1]) and path[2] == ':') path[1..] else path;
        }
        if (std.mem.eql(u8, arg, "--output") and i + 1 < args.len) destination = args[i + 1];
    }
    const path = source orelse return error.ExpectedLocalFileUrl;
    const output = destination orelse return error.MissingOutput;
    const manifest = std.mem.endsWith(u8, path, "manifest.json");
    const cwd = std.Io.Dir.cwd();
    const counter = try cwd.createFile(init.io, "download-count", .{ .read = true, .truncate = false });
    {
        defer counter.close(init.io);
        try counter.lock(init.io, .exclusive);
        defer counter.unlock(init.io);
        const end = try counter.length(init.io);
        try counter.writePositionalAll(init.io, if (manifest) "manifest\n" else "archive\n", end);
    }
    if (manifest) {
        try cwd.writeFile(init.io, .{ .sub_path = "manifest-started", .data = "ready" });
        var buffer: [1]u8 = undefined;
        if (try std.Io.File.stdin().readStreaming(init.io, &.{&buffer}) != 1 or buffer[0] != 'r') return error.MissingRelease;
    }
    try cwd.copyFile(path, cwd, output, init.io, .{});
}
