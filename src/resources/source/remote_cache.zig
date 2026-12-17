// Remote resource disk cache and conditional HTTP validator persistence.
const std = @import("std");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const source_limits = @import("limits.zig");

const compat_fs = platform.compat.fs;
const compat_random = platform.compat.random;
const SCOPE = "resource.source.remote";

pub const CacheIdentity = struct {
    name: []const u8,
    url: []const u8,
};

/// The directory belongs to this instance; keep every configured identity, including unloaded resources.
pub fn pruneUnused(io: std.Io, allocator: std.mem.Allocator, cache_dir: []const u8, current: CacheIdentity, active: []const CacheIdentity) !void {
    const current_paths = try buildCachePaths(allocator, cache_dir, current.name, current.url);
    defer current_paths.deinit(allocator);
    const current_file = try compat_fs.openFile(io, current_paths.cache, .{});
    current_file.close(io);
    var keep: std.StringHashMap(void) = .init(allocator);
    defer {
        var keys = keep.keyIterator();
        while (keys.next()) |key| allocator.free(key.*);
        keep.deinit();
    }
    for (active) |identity| {
        const paths = try buildCachePaths(allocator, cache_dir, identity.name, identity.url);
        defer paths.deinit(allocator);
        const basename = std.Io.Dir.path.basename(paths.cache);
        const stem = try allocator.dupe(u8, basename[0 .. basename.len - ".cache".len]);
        const result = keep.getOrPut(stem) catch |err| {
            allocator.free(stem);
            return err;
        };
        if (result.found_existing) allocator.free(stem);
    }
    const files = try compat_fs.listFilePathsMatchingAlloc(io, allocator, cache_dir, "", "");
    defer {
        for (files) |file| allocator.free(file);
        allocator.free(files);
    }
    files: for (files) |file| {
        const name = std.Io.Dir.path.basename(file);
        const suffix_len: usize = if (std.mem.endsWith(u8, name, ".cache")) 6 else if (std.mem.endsWith(u8, name, ".meta")) 5 else continue;
        const stem = name[0 .. name.len - suffix_len];
        const separator = std.mem.lastIndexOfScalar(u8, stem, '-') orelse continue;
        if (separator == 0 or separator > 64) continue;
        for (stem[0..separator]) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-' and ch != '.') continue :files;
        }
        const hash = stem[separator + 1 ..];
        if (hash.len == 0 or hash.len > 16) continue;
        for (hash) |ch| {
            if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) continue :files;
        }
        if (keep.contains(stem)) continue;
        compat_fs.deleteFile(io, file) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
    }
}

pub const CacheMeta = struct {
    etag: ?[]u8,
    last_modified: ?[]u8,

    pub fn deinit(self: CacheMeta, allocator: std.mem.Allocator) void {
        if (self.etag) |v| allocator.free(v);
        if (self.last_modified) |v| allocator.free(v);
    }
};

pub fn save(
    io: std.Io,
    allocator: std.mem.Allocator,
    cache_dir: []const u8,
    resource_name: []const u8,
    url: []const u8,
    content: []const u8,
    etag: ?[]const u8,
    last_modified: ?[]const u8,
) !void {
    try compat_fs.createDirPath(io, cache_dir);
    const paths = try buildCachePaths(allocator, cache_dir, resource_name, url);
    defer paths.deinit(allocator);
    // Invalidate old validators before replacing the content they describe.
    compat_fs.deleteFile(io, paths.meta) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
    try saveCache(io, allocator, paths.cache, content);
    try saveCacheMeta(io, allocator, paths.meta, etag, last_modified);
}

const CachePaths = struct {
    cache: []u8,
    meta: []u8,

    fn deinit(self: CachePaths, allocator: std.mem.Allocator) void {
        allocator.free(self.cache);
        allocator.free(self.meta);
    }
};

pub fn updateMeta(
    io: std.Io,
    allocator: std.mem.Allocator,
    cache_dir: []const u8,
    resource_name: []const u8,
    url: []const u8,
    etag: ?[]const u8,
    last_modified: ?[]const u8,
) !void {
    try compat_fs.createDirPath(io, cache_dir);
    const paths = try buildCachePaths(allocator, cache_dir, resource_name, url);
    defer paths.deinit(allocator);
    try saveCacheMeta(io, allocator, paths.meta, etag, last_modified);
}

fn saveCache(
    io: std.Io,
    allocator: std.mem.Allocator,
    cache_path: []const u8,
    content: []const u8,
) !void {
    const tmp_filename = try allocator.print("{s}.{x}.tmp", .{ cache_path, compat_random.fastSeed() });
    defer allocator.free(tmp_filename);

    var file = try compat_fs.createFile(io, tmp_filename, .{ .truncate = true, .read = false });
    var closed = false;
    errdefer compat_fs.deleteFile(io, tmp_filename) catch {};
    errdefer if (!closed) file.close(io);

    var wbuf: [4096]u8 = undefined;
    var w = file.writer(io, &wbuf);
    try w.interface.writeAll(content);
    try w.interface.flush();

    file.close(io);
    closed = true;

    try compat_fs.renameFile(io, tmp_filename, cache_path);

    logger.debug(SCOPE, "缓存已保存：{s}", .{cache_path});
}

pub fn loadFromCache(
    io: std.Io,
    allocator: std.mem.Allocator,
    cache_dir: []const u8,
    resource_name: []const u8,
    url: []const u8,
) ![]u8 {
    const paths = try buildCachePaths(allocator, cache_dir, resource_name, url);
    defer paths.deinit(allocator);

    const content = try compat_fs.readFileAlloc(io, allocator, paths.cache, source_limits.MAX_CONTENT_BYTES);

    logger.info(SCOPE, "从缓存加载：{s}（{d} 字节）", .{ paths.cache, content.len });

    return content;
}

pub fn loadCacheMeta(
    io: std.Io,
    allocator: std.mem.Allocator,
    cache_dir: []const u8,
    resource_name: []const u8,
    url: []const u8,
) !CacheMeta {
    const paths = try buildCachePaths(allocator, cache_dir, resource_name, url);
    defer paths.deinit(allocator);
    const content = try compat_fs.readFileAlloc(io, allocator, paths.meta, 64 * 1024);
    defer allocator.free(content);

    var result = CacheMeta{ .etag = null, .last_modified = null };
    errdefer result.deinit(allocator);
    var iter = std.mem.splitScalar(u8, content, '\n');
    while (iter.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0) continue;
        if (std.ascii.startsWithIgnoreCase(line, "etag:")) {
            const value = std.mem.trim(u8, line[5..], " \t");
            if (value.len > 0) {
                const owned = try allocator.dupe(u8, value);
                if (result.etag) |old| allocator.free(old);
                result.etag = owned;
            }
        } else if (std.ascii.startsWithIgnoreCase(line, "last_modified:")) {
            const value = std.mem.trim(u8, line[14..], " \t");
            if (value.len > 0) {
                const owned = try allocator.dupe(u8, value);
                if (result.last_modified) |old| allocator.free(old);
                result.last_modified = owned;
            }
        }
    }

    return result;
}

fn saveCacheMeta(
    io: std.Io,
    allocator: std.mem.Allocator,
    meta_path: []const u8,
    etag: ?[]const u8,
    last_modified: ?[]const u8,
) !void {
    const tmp_filename = try allocator.print("{s}.{x}.tmp", .{ meta_path, compat_random.fastSeed() });
    defer allocator.free(tmp_filename);

    var file = try compat_fs.createFile(io, tmp_filename, .{ .truncate = true, .read = false });
    var closed = false;
    errdefer compat_fs.deleteFile(io, tmp_filename) catch {};
    errdefer if (!closed) file.close(io);

    var wbuf: [1024]u8 = undefined;
    var w = file.writer(io, &wbuf);
    if (etag) |v| {
        try w.interface.writeAll("etag: ");
        try w.interface.writeAll(v);
        try w.interface.writeAll("\n");
    }
    if (last_modified) |v| {
        try w.interface.writeAll("last_modified: ");
        try w.interface.writeAll(v);
        try w.interface.writeAll("\n");
    }
    try w.interface.flush();

    file.close(io);
    closed = true;
    try compat_fs.renameFile(io, tmp_filename, meta_path);
    logger.debug(SCOPE, "缓存元信息已保存：{s}", .{meta_path});
}

fn buildCachePaths(
    allocator: std.mem.Allocator,
    cache_dir: []const u8,
    resource_name: []const u8,
    url: []const u8,
) !CachePaths {
    const hash = std.hash.Wyhash.hash(std.hash.Wyhash.hash(0, resource_name), url);

    var safe_name_buf: [64]u8 = undefined;
    const safe_name = sanitizeResourceName(resource_name, &safe_name_buf);

    const cache = try allocator.print("{s}/{s}-{x}.cache", .{ cache_dir, safe_name, hash });
    errdefer allocator.free(cache);
    const meta = try allocator.print("{s}/{s}-{x}.meta", .{ cache_dir, safe_name, hash });
    return .{ .cache = cache, .meta = meta };
}

fn sanitizeResourceName(name: []const u8, buf: []u8) []const u8 {
    var out_len: usize = 0;
    for (name) |ch| {
        if (out_len >= buf.len) break;
        if (std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-' or ch == '.') {
            buf[out_len] = ch;
        } else {
            buf[out_len] = '_';
        }
        out_len += 1;
    }

    if (out_len == 0) {
        const fallback = "resource";
        const n = @min(buf.len, fallback.len);
        @memcpy(buf[0..n], fallback[0..n]);
        return buf[0..n];
    }

    return buf[0..out_len];
}
