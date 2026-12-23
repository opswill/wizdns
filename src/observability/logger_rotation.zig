// observability/logger_rotation.zig - file log rotation and archive cleanup

const std = @import("std");
const platform = @import("../platform/mod.zig");

const compat_console = platform.compat.console;
const compat_fs = platform.compat.fs;

pub const RotateConfig = struct {
    max_size_mb: ?u64 = null,
    daily: bool = false,
    max_files: usize = 7,
};

pub const RotateState = struct {
    max_size_bytes: ?u64,
    daily: bool,
    max_files: usize,
    last_day_key: i32,
};

pub fn buildRotateState(cfg: RotateConfig, active_log_mtime: ?i64) !RotateState {
    const max_size_bytes = if (cfg.max_size_mb) |mb| blk: {
        if (mb == 0) return error.InvalidRotateMaxSize;
        const mb_bytes = std.math.mul(u64, mb, 1024 * 1024) catch return error.InvalidRotateMaxSize;
        break :blk mb_bytes;
    } else null;

    if (!cfg.daily and max_size_bytes == null) {
        return error.InvalidRotateConfig;
    }
    if (cfg.max_files == 0) {
        return error.InvalidRotateMaxFiles;
    }

    return .{
        .max_size_bytes = max_size_bytes,
        .daily = cfg.daily,
        .max_files = cfg.max_files,
        .last_day_key = if (active_log_mtime) |mtime|
            dayKey(platform.compat.time.getLocalTimeAtEpochSeconds(mtime) catch platform.compat.time.getLocalTime())
        else
            currentDayKey(),
    };
}

pub fn initArchiveTracking(logger: anytype) !void {
    const base = logger.output_path orelse return;
    const dir_path = std.Io.Dir.path.dirname(base) orelse ".";
    const base_name = std.Io.Dir.path.basename(base);
    const prefix = try logger.allocator.print("{s}.", .{base_name});
    defer logger.allocator.free(prefix);

    var found: std.ArrayList([]u8) = .empty;
    errdefer {
        for (found.items) |path| logger.allocator.free(path);
        found.deinit(logger.allocator);
    }
    const paths = try compat_fs.listFilePathsMatchingAlloc(logger.io, logger.allocator, dir_path, prefix, "");
    defer logger.allocator.free(paths);
    for (paths, 0..) |path, idx| {
        if (!isManagedArchivePath(base_name, path)) {
            logger.allocator.free(path);
            continue;
        }
        found.append(logger.allocator, path) catch |err| {
            logger.allocator.free(path);
            for (paths[idx + 1 ..]) |remaining| logger.allocator.free(remaining);
            return err;
        };
    }

    logger.archive_files = found;
    sortArchives(logger);
    cleanupArchives(logger);
}

fn isManagedArchivePath(base_name: []const u8, path: []const u8) bool {
    const name = std.Io.Dir.path.basename(path);
    if (!std.mem.startsWith(u8, name, base_name) or
        name.len <= base_name.len or name[base_name.len] != '.') return false;

    const tail = name[base_name.len + 1 ..];
    const plain = std.mem.cutSuffix(u8, tail, ".gz") orelse tail;
    if (std.mem.cutSuffix(u8, plain, ".archive")) |stem| {
        return isPreviousArchiveStem(stem) or isLegacyArchiveStem(stem);
    }
    if (parseCurrentArchiveStem(plain) != null) return true;
    return plain.len != tail.len and plain.len == 23 and isLegacyTimestamp(plain[0..19]) and
        plain[19] == '.' and allDigits(plain[20..]);
}

fn parseCurrentArchiveStem(stem: []const u8) ?u32 {
    if (stem.len < 19 or stem[8] != '-' or stem[15] != '-') return null;
    if (!allDigits(stem[0..8]) or !allDigits(stem[9..15])) return null;
    // Retention must only delete names the rotation writer can produce.
    const digits = stem[16..];
    if (!allDigits(digits) or (digits.len > 3 and digits[0] == '0')) return null;
    const sequence = std.fmt.parseInt(u32, digits, 10) catch return null;
    return if (sequence == 0) null else sequence;
}

fn isPreviousArchiveStem(stem: []const u8) bool {
    if (stem.len != 32 or stem[8] != '-' or stem[15] != '.') return false;
    if (!allDigits(stem[0..8]) or !allDigits(stem[9..15])) return false;
    for (stem[16..]) |byte| if (!std.ascii.isHex(byte)) return false;
    return true;
}

fn isLegacyArchiveStem(stem: []const u8) bool {
    return stem.len == 65 and isLegacyTimestamp(stem[0..19]) and
        stem[19] == '.' and allDigits(stem[20..40]) and
        stem[40] == '.' and allDigits(stem[41..44]) and
        stem[44] == '.' and allDigits(stem[45..]);
}

fn isLegacyTimestamp(value: []const u8) bool {
    return value.len == 19 and value[4] == '-' and value[7] == '-' and
        value[10] == '_' and value[13] == '-' and value[16] == '-' and
        allDigits(value[0..4]) and allDigits(value[5..7]) and
        allDigits(value[8..10]) and allDigits(value[11..13]) and
        allDigits(value[14..16]) and allDigits(value[17..19]);
}

fn allDigits(value: []const u8) bool {
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

pub fn deinitArchiveTracking(logger: anytype) void {
    for (logger.archive_files.items) |path| {
        logger.allocator.free(path);
    }
    logger.archive_files.deinit(logger.allocator);
    logger.archive_files = .empty;
}

pub fn rotateIfNeeded(logger: anytype, incoming_len: usize) void {
    if (!shouldRotate(logger, incoming_len)) return;

    const old_path = logger.output_path orelse return;
    const plain_archive = buildArchivePath(logger) catch {
        compat_console.writeAll("[observability.logger] 构造归档文件名失败，跳过本次轮转\n");
        return;
    };
    var plain_owned = true;
    defer if (plain_owned) logger.allocator.free(plain_archive);
    const gz_archive = logger.allocator.print("{s}.gz", .{plain_archive}) catch {
        compat_console.writeAll("[observability.logger] 构造 gzip 归档文件名失败，跳过本次轮转\n");
        return;
    };
    var gz_owned = true;
    defer if (gz_owned) logger.allocator.free(gz_archive);
    // Reserve both paths before touching files; compression may leave both on disk.
    logger.archive_files.ensureUnusedCapacity(logger.allocator, 2) catch {
        compat_console.writeAll("[observability.logger] 预留归档记录失败，跳过本次轮转\n");
        return;
    };

    if (logger.file) |f| {
        f.close(logger.io);
        logger.file = null;
    }

    compat_fs.renameFile(logger.io, old_path, plain_archive) catch {
        _ = openForAppend(logger, old_path) catch {
            compat_console.writeAll("[observability.logger] 日志轮转重命名和重新打开活动文件均失败\n");
            return;
        };
        compat_console.writeAll("[observability.logger] 日志轮转重命名失败，已回退继续写当前文件\n");
        return;
    };

    logger.file = compat_fs.createFile(logger.io, old_path, .{ .truncate = true, .read = true }) catch {
        compat_fs.renameFile(logger.io, plain_archive, old_path) catch {
            plain_owned = false;
            trackArchiveAndCleanup(logger, plain_archive);
        };
        _ = openForAppend(logger, old_path) catch {
            compat_console.writeAll("[observability.logger] 日志轮转后重建和重新打开活动文件均失败\n");
            return;
        };
        compat_console.writeAll("[observability.logger] 日志轮转后重建活动文件失败，已尝试回退\n");
        return;
    };
    logger.file_pos = 0;

    if (logger.rotate) |*r| {
        r.last_day_key = currentDayKey();
    }

    compressFileToGzip(logger, plain_archive, gz_archive) catch {
        compat_console.writeAll("[observability.logger] 归档 gzip 压缩失败，保留未压缩归档\n");
        plain_owned = false;
        trackArchiveAndCleanup(logger, plain_archive);
        return;
    };

    var plain_deleted = true;
    compat_fs.deleteFile(logger.io, plain_archive) catch {
        plain_deleted = false;
        compat_console.writeAll("[observability.logger] 删除已压缩的日志归档失败，保留未压缩文件\n");
    };
    gz_owned = false;
    trackArchiveAndCleanup(logger, gz_archive);
    if (!plain_deleted) {
        plain_owned = false;
        trackArchiveAndCleanup(logger, plain_archive);
    }
}

pub fn openForAppend(logger: anytype, path: []const u8) !std.Io.File.Stat {
    const file = try compat_fs.createFile(logger.io, path, .{ .truncate = false, .read = true });
    errdefer file.close(logger.io);
    // Positional writes must never start at zero if stat fails.
    const stat = try file.stat(logger.io);
    logger.file = file;
    logger.file_pos = stat.size;
    return stat;
}

fn shouldRotate(logger: anytype, incoming_len: usize) bool {
    const r = logger.rotate orelse return false;
    if (logger.file == null or logger.output_path == null or logger.file_pos == 0) return false;
    if (r.daily and currentDayKey() != r.last_day_key) return true;
    const max_bytes = r.max_size_bytes orelse return false;
    return (std.math.add(u64, logger.file_pos, @intCast(incoming_len)) catch return true) > max_bytes;
}

fn currentDayKey() i32 {
    return dayKey(platform.compat.time.getLocalTime());
}

fn dayKey(lt: platform.compat.time.LocalTime) i32 {
    const year: i64 = @intCast(lt.year);
    const month: i64 = @intCast(lt.month);
    const day: i64 = @intCast(lt.day);
    const day_key = year * 10000 + month * 100 + day;
    return @as(i32, @intCast(std.math.clamp(day_key, @as(i64, std.math.minInt(i32)), @as(i64, std.math.maxInt(i32)))));
}

fn buildArchivePath(logger: anytype) ![]u8 {
    const base = logger.output_path orelse return error.InvalidRotateOutput;
    const lt = platform.compat.time.getLocalTime();
    var timestamp_buffer: [15]u8 = undefined;
    const timestamp = try std.mem.print(
        &timestamp_buffer,
        "{d:0>4}{d:0>2}{d:0>2}-{d:0>2}{d:0>2}{d:0>2}",
        .{ lt.year, lt.month, lt.day, lt.hour, lt.minute, lt.second },
    );
    var sequence: u32 = 1;
    const base_name = std.Io.Dir.path.basename(base);
    for (logger.archive_files.items) |path| {
        const existing = currentArchiveSequence(base_name, path, timestamp) orelse continue;
        if (existing >= sequence) sequence = std.math.add(u32, existing, 1) catch return error.ArchiveSequenceOverflow;
    }
    return logger.allocator.print(
        "{s}.{s}-{d:0>3}",
        .{ base, timestamp, sequence },
    );
}

fn currentArchiveSequence(base_name: []const u8, path: []const u8, timestamp: []const u8) ?u32 {
    const name = std.Io.Dir.path.basename(path);
    if (!std.mem.startsWith(u8, name, base_name) or
        name.len <= base_name.len or name[base_name.len] != '.') return null;

    const tail = name[base_name.len + 1 ..];
    const stem = std.mem.cutSuffix(u8, tail, ".gz") orelse tail;
    const sequence = parseCurrentArchiveStem(stem) orelse return null;
    if (!std.mem.eql(u8, stem[0..timestamp.len], timestamp)) return null;
    return sequence;
}

fn compressFileToGzip(logger: anytype, src_path: []const u8, dst_path: []const u8) !void {
    const tmp_path = try logger.allocator.print("{s}.tmp", .{dst_path});
    defer logger.allocator.free(tmp_path);
    var src = try compat_fs.openFile(logger.io, src_path, .{ .mode = .read_only, .allow_directory = false });
    defer src.close(logger.io);

    var dst = try compat_fs.createFile(logger.io, tmp_path, .{ .truncate = true, .read = false });
    var closed = false;
    errdefer compat_fs.deleteFile(logger.io, tmp_path) catch {};
    defer if (!closed) dst.close(logger.io);

    const out_buf = try logger.allocator.alloc(u8, 8192);
    defer logger.allocator.free(out_buf);
    var out_writer = dst.writer(logger.io, out_buf);

    const deflate_buf = try logger.allocator.alloc(u8, std.compress.flate.max_window_len);
    defer logger.allocator.free(deflate_buf);
    const compressor = try logger.allocator.create(std.compress.flate.Compress);
    defer logger.allocator.destroy(compressor);
    compressor.* = try std.compress.flate.Compress.init(
        &out_writer.interface,
        deflate_buf,
        .gzip,
        .default,
    );

    var offset: u64 = 0;
    const in_buf = try logger.allocator.alloc(u8, 8192);
    defer logger.allocator.free(in_buf);
    while (true) {
        const got = try src.readPositionalAll(logger.io, in_buf, offset);
        if (got == 0) break;
        try compressor.writer.writeAll(in_buf[0..got]);
        offset += got;
    }

    try compressor.finish();
    try out_writer.interface.flush();
    dst.close(logger.io);
    closed = true;
    try compat_fs.renameFile(logger.io, tmp_path, dst_path);
}

// Consumes the path using capacity reserved before rotation.
fn trackArchiveAndCleanup(logger: anytype, archived_path: []u8) void {
    logger.archive_files.appendAssumeCapacity(archived_path);
    sortArchives(logger);
    cleanupArchives(logger);
}

// Compare both legacy YYYY-MM-DD_HH-MM-SS and compact YYYYMMDD-HHMMSS names.
fn archiveTimestamp(tail: []const u8) [14]u8 {
    if (tail[4] == '-') {
        return tail[0..4].* ++ tail[5..7].* ++ tail[8..10].* ++ tail[11..13].* ++ tail[14..16].* ++ tail[17..19].*;
    }
    return tail[0..8].* ++ tail[9..15].*;
}

fn sortArchives(logger: anytype) void {
    const prefix_len = std.Io.Dir.path.basename(logger.output_path.?).len + 1;
    std.sort.pdq([]u8, logger.archive_files.items, prefix_len, struct {
        fn lessThan(prefix: usize, a: []u8, b: []u8) bool {
            const a_tail = std.Io.Dir.path.basename(a)[prefix..];
            const b_tail = std.Io.Dir.path.basename(b)[prefix..];
            const order = std.mem.order(u8, &archiveTimestamp(a_tail), &archiveTimestamp(b_tail));
            if (order != .eq) return order == .lt;
            const a_seq = parseCurrentArchiveStem(std.mem.cutSuffix(u8, a_tail, ".gz") orelse a_tail);
            const b_seq = parseCurrentArchiveStem(std.mem.cutSuffix(u8, b_tail, ".gz") orelse b_tail);
            if (a_seq != null and b_seq != null and a_seq != b_seq) return a_seq.? < b_seq.?;
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
}

fn cleanupArchives(logger: anytype) void {
    const r = logger.rotate orelse return;
    const files = &logger.archive_files;
    if (files.items.len <= r.max_files) return;

    // Only expire archives older than the newest `max_files` entries so a blocked delete never removes fresh logs.
    const expire_count = files.items.len - r.max_files;
    var write_idx: usize = 0;
    for (files.items, 0..) |path, idx| {
        if (idx < expire_count) {
            var deleted = true;
            compat_fs.deleteFile(logger.io, path) catch |err| {
                if (err != error.FileNotFound) {
                    deleted = false;
                    compat_console.writeAll("[observability.logger] 删除过期日志归档失败，稍后重试\n");
                }
            };
            if (deleted) {
                logger.allocator.free(path);
                continue;
            }
        }
        files.items[write_idx] = path;
        write_idx += 1;
    }
    files.items.len = write_idx;
}
