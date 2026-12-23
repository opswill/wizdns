// Bounded file reads and cross-platform filesystem operations.

const std = @import("std");

pub const File = std.Io.File;

fn readStreamingChunk(file: File, io: std.Io, dest: []u8) !usize {
    var total: usize = 0;
    while (total < dest.len) {
        var slices = [_][]u8{dest[total..]};
        const n = file.readStreaming(io, &slices) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        total += n;
    }
    return total;
}

/// Reads an already-open regular or streaming file into memory; caller owns the returned slice.
pub fn readOpenFileAlloc(io: std.Io, allocator: std.mem.Allocator, file: File, max_bytes: usize) ![]u8 {
    const known_length = file.length(io) catch |err| switch (err) {
        error.Streaming => null,
        else => return err,
    };
    if (known_length) |length| if (length > max_bytes) return error.FileTooBig;

    const known_capacity: usize = if (known_length) |length| @intCast(length) else 0;
    const initial = @min(max_bytes, @max(@as(usize, 4096), known_capacity));
    var buf = try allocator.alloc(u8, initial);
    errdefer allocator.free(buf);

    var used: usize = 0;
    while (true) {
        used += try readStreamingChunk(file, io, buf[used..]);
        if (used < buf.len) return allocator.realloc(buf, used);

        // Probe EOF before growing or rejecting a file exactly at the limit.
        var extra: [1]u8 = undefined;
        if (try readStreamingChunk(file, io, &extra) == 0) break;
        if (used == max_bytes) return error.FileTooBig;

        const grown = if (used > max_bytes / 2) max_bytes else used * 2;
        buf = try allocator.realloc(buf, grown);
        buf[used] = extra[0];
        used += 1;
    }
    return buf;
}

/// Reads an entire regular or streaming file into memory; caller owns the returned slice.
pub fn readFileAlloc(io: std.Io, allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    var file = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only, .allow_directory = false });
    defer file.close(io);
    return readOpenFileAlloc(io, allocator, file, max_bytes);
}

pub fn createDirPath(io: std.Io, sub_path: []const u8) !void {
    try std.Io.Dir.cwd().createDirPath(io, sub_path);
}

pub fn createFile(io: std.Io, sub_path: []const u8, flags: std.Io.Dir.CreateFileOptions) !File {
    return std.Io.Dir.cwd().createFile(io, sub_path, flags);
}

pub fn openFile(io: std.Io, sub_path: []const u8, flags: std.Io.Dir.OpenFileOptions) !File {
    return std.Io.Dir.cwd().openFile(io, sub_path, flags);
}

pub fn deleteFile(io: std.Io, sub_path: []const u8) !void {
    try std.Io.Dir.cwd().deleteFile(io, sub_path);
}

/// Atomic within the same directory.
pub fn renameFile(io: std.Io, old_path: []const u8, new_path: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    try cwd.rename(old_path, cwd, new_path, io);
}

pub fn listFilePathsMatchingAlloc(
    io: std.Io,
    allocator: std.mem.Allocator,
    dir_path: []const u8,
    prefix: []const u8,
    suffix: []const u8,
) ![][]u8 {
    var dir = if (std.Io.Dir.path.isAbsolute(dir_path))
        try std.Io.Dir.openDirAbsolute(io, dir_path, .{ .iterate = true })
    else
        try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);

    var paths: std.ArrayList([]u8) = .empty;
    errdefer {
        for (paths.items) |path| allocator.free(path);
        paths.deinit(allocator);
    }

    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or
            !std.mem.startsWith(u8, entry.name, prefix) or
            !std.mem.endsWith(u8, entry.name, suffix)) continue;
        const path = try std.Io.Dir.path.join(allocator, &.{ dir_path, entry.name });
        errdefer allocator.free(path);
        try paths.append(allocator, path);
    }
    return try paths.toOwnedSlice(allocator);
}
