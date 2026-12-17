// Verify rotation retains ownership of every archive under allocation failures.
const std = @import("std");
const wizdns = @import("wizdns");
const rotation = wizdns.internals.observability.logger_rotation;
const fs = wizdns.platform.compat.fs;
const tmpdir = @import("../../support/core/tmpdir.zig");

test "logger rotation: allocation failures leave all archives tracked" {
    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var saw_skipped = false;
    var saw_plain = false;
    var saw_compressed = false;
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var dir = tmpdir.Tmp.init();
        defer dir.deinit();
        const path = try dir.pathAlloc(std.testing.allocator, "rotate.log");
        defer std.testing.allocator.free(path);
        try tmpdir.writeFile(dir.dir(), "rotate.log", "preserve this log");
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var state = struct {
            allocator: std.mem.Allocator,
            io: std.Io,
            output_path: ?[]const u8,
            file: ?std.Io.File,
            file_pos: u64 = 17,
            rotate: ?rotation.RotateState,
            archive_files: std.ArrayList([]u8) = .empty,
        }{
            .allocator = failing.allocator(),
            .io = io,
            .output_path = path,
            .file = try fs.openFile(io, path, .{ .mode = .read_write }),
            .rotate = .{ .max_size_bytes = 1, .daily = false, .max_files = 7, .last_day_key = 0 },
        };
        defer {
            if (state.file) |file| file.close(io);
            rotation.deinitArchiveTracking(&state);
        }
        rotation.rotateIfNeeded(&state, 1);
        try std.testing.expect(state.file != null);
        const paths = try fs.listFilePathsMatchingAlloc(io, std.testing.allocator, std.Io.Dir.path.dirname(path).?, "rotate.log.", "");
        defer {
            for (paths) |archive| std.testing.allocator.free(archive);
            std.testing.allocator.free(paths);
        }
        try std.testing.expectEqual(paths.len, state.archive_files.items.len);
        if (paths.len == 0) saw_skipped = true;
        for (paths) |archive| {
            if (std.mem.endsWith(u8, archive, ".gz")) saw_compressed = true else saw_plain = true;
            var found = false;
            for (state.archive_files.items) |tracked| {
                if (std.mem.eql(u8, archive, tracked)) found = true;
            }
            try std.testing.expect(found);
        }
        if (!failing.has_induced_failure) break;
    }
    try std.testing.expect(saw_skipped and saw_plain and saw_compressed);
}
