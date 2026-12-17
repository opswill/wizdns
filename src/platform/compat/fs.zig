// src/platform/compat/fs.zig - Cross-platform filesystem helpers.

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
    var cap = @min(max_bytes, @max(@as(usize, 4096), known_capacity));
    if (cap == 0) {
        var extra: [1]u8 = undefined;
        const extra_n = try readStreamingChunk(file, io, &extra);
        if (extra_n != 0) return error.FileTooBig;
        return try allocator.alloc(u8, 0);
    }

    var buf = try allocator.alloc(u8, cap);
    errdefer allocator.free(buf);

    var used: usize = 0;
    while (true) {
        if (used == cap) {
            var extra: [1]u8 = undefined;
            const extra_n = try readStreamingChunk(file, io, &extra);
            if (extra_n == 0) break;
            if (cap >= max_bytes) return error.FileTooBig;

            const grown = if (cap > max_bytes / 2) max_bytes else cap * 2;
            buf = try allocator.realloc(buf, grown);
            cap = grown;
            buf[used] = extra[0];
            used += 1;
            continue;
        }

        const n = try readStreamingChunk(file, io, buf[used..cap]);
        const reached_end = n < cap - used;
        used += n;
        if (reached_end) break;
    }

    if (used != cap) buf = try allocator.realloc(buf, used);
    return buf;
}

/// Reads an entire regular or streaming file into memory; caller owns the returned slice.
pub fn readFileAlloc(io: std.Io, allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    var file = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only, .allow_directory = false });
    defer file.close(io);
    return readOpenFileAlloc(io, allocator, file, max_bytes);
}

/// 确保目录路径存在。
pub fn createDirPath(io: std.Io, sub_path: []const u8) !void {
    try std.Io.Dir.cwd().createDirPath(io, sub_path);
}

/// 创建文件（可用于日志等）。
pub fn createFile(io: std.Io, sub_path: []const u8, flags: std.Io.Dir.CreateFileOptions) !File {
    return std.Io.Dir.cwd().createFile(io, sub_path, flags);
}

/// 打开文件。
pub fn openFile(io: std.Io, sub_path: []const u8, flags: std.Io.Dir.OpenFileOptions) !File {
    return std.Io.Dir.cwd().openFile(io, sub_path, flags);
}

/// 删除文件。
pub fn deleteFile(io: std.Io, sub_path: []const u8) !void {
    try std.Io.Dir.cwd().deleteFile(io, sub_path);
}

/// 原子重命名（同一目录内）。
pub fn renameFile(io: std.Io, old_path: []const u8, new_path: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    try cwd.rename(old_path, cwd, new_path, io);
}

/// 返回目录中匹配前后缀的普通文件完整路径；调用方释放每个路径及外层 slice。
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
