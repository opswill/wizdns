// Verify archive retention recovers from missing files and deletion failures.
const std = @import("std");
const wizdns = @import("wizdns");
const rotation = wizdns.internals.observability.logger_rotation;
const fs = wizdns.platform.compat.fs;
const tmpdir = @import("../../support/core/tmpdir.zig");

test "logger rotation: retention handles missing archives and retries failed deletions" {
    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ false, true }) |block_delete| {
        var dir = tmpdir.Tmp.init();
        defer dir.deinit();
        const path = try dir.pathAlloc(std.testing.allocator, "rotate.log");
        defer std.testing.allocator.free(path);
        try tmpdir.writeFile(dir.dir(), "rotate.log", "active");
        const names = [_][]const u8{
            "rotate.log.20200101-000000-001.gz",
            "rotate.log.20200101-000000-002.gz",
            "rotate.log.20200101-000000-003.gz",
        };
        for (names) |name| try tmpdir.writeFile(dir.dir(), name, "archive");
        var state = struct {
            allocator: std.mem.Allocator = std.testing.allocator,
            io: std.Io,
            output_path: ?[]const u8,
            file: ?std.Io.File,
            file_pos: u64 = 6,
            rotate: ?rotation.RotateState,
            archive_files: std.ArrayList([]u8) = .empty,
        }{
            .io = io,
            .output_path = path,
            .file = try fs.openFile(io, path, .{ .mode = .read_write }),
            .rotate = .{ .max_size_bytes = 1, .daily = false, .max_files = 3, .last_day_key = 0 },
        };
        defer {
            if (state.file) |file| file.close(io);
            rotation.deinitArchiveTracking(&state);
        }
        try rotation.initArchiveTracking(&state);
        try dir.dir().deleteFile(io, names[1]);
        if (block_delete) try dir.dir().createDir(io, names[1], .default_dir);
        state.rotate.?.max_files = 1;
        rotation.rotateIfNeeded(&state, 1);
        if (block_delete) {
            try std.testing.expectEqual(@as(usize, 2), state.archive_files.items.len);
            try std.testing.expectEqualStrings(names[1], std.Io.Dir.path.basename(state.archive_files.items[0]));
            try dir.dir().deleteDir(io, names[1]);
            try state.file.?.writePositionalAll(io, "next", 0);
            state.file_pos = 4;
            rotation.rotateIfNeeded(&state, 1);
        }
        try std.testing.expectEqual(@as(usize, 1), state.archive_files.items.len);
        for (names) |name| {
            try std.testing.expectError(error.FileNotFound, dir.dir().openFile(io, name, .{}));
        }
        var archive = try fs.openFile(io, state.archive_files.items[0], .{ .mode = .read_only });
        archive.close(io);
    }
}

test "logger rotation: mixed archive formats retain the latest timestamp" {
    var dir = tmpdir.Tmp.init();
    defer dir.deinit();
    const io = std.testing.io;
    const path = try dir.pathAlloc(std.testing.allocator, "rotate.log");
    defer std.testing.allocator.free(path);
    const recent = "rotate.log.2026-12-01_00-00-00.001.gz";
    const old = "rotate.log.20260101-000000-001.gz";
    try tmpdir.writeFile(dir.dir(), recent, "recent");
    try tmpdir.writeFile(dir.dir(), old, "old");
    const logger = try wizdns.observability.logger.Logger.init(io, std.testing.allocator, .err, path, .{ .daily = true, .max_files = 1 });
    logger.deinit();
    const file = try dir.dir().openFile(io, recent, .{});
    file.close(io);
    try std.testing.expectError(error.FileNotFound, dir.dir().openFile(io, old, .{}));
}

test "logger rotation: retention ignores invalid archive sequence names" {
    var dir = tmpdir.Tmp.init();
    defer dir.deinit();
    const io = std.testing.io;
    const path = try dir.pathAlloc(std.testing.allocator, "rotate.log");
    defer std.testing.allocator.free(path);
    const unrelated = [_][]const u8{
        "rotate.log.20250101-000000-1_2.gz",
        "rotate.log.20250101-000000-+12",
        "rotate.log.20250101-000000-000",
        "rotate.log.20250101-000000-1.gz",
        "rotate.log.20250101-000000-0001.gz",
    };
    for (unrelated) |name| try tmpdir.writeFile(dir.dir(), name, "unrelated");
    try tmpdir.writeFile(dir.dir(), "rotate.log.20260101-000000-001.gz", "archive");
    const logger = try wizdns.observability.logger.Logger.init(io, std.testing.allocator, .err, path, .{ .daily = true, .max_files = 1 });
    logger.deinit();
    for (unrelated) |name| {
        const file = try dir.dir().openFile(io, name, .{});
        file.close(io);
    }
}
