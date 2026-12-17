// Local file resource source loader and file identity probing.
const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const source_limits = @import("limits.zig");
const compat_fs = platform.compat.fs;

const SCOPE = "resource.source.local";

pub const LocalLoadResult = struct {
    content: []u8,
    identity: types.LocalFileIdentity,
};

fn identityFromStat(stat: std.Io.File.Stat) types.LocalFileIdentity {
    return .{
        .mtime_ns = @intCast(stat.mtime.toNanoseconds()),
        .size = stat.size,
        .inode = stat.inode,
    };
}

/// Opens the file once, captures its identity, and reads its content from the same handle.
pub fn loadWithIdentity(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: types.LocalSource,
) !LocalLoadResult {
    logger.debug(SCOPE, "Loading local file: {s}", .{source.path});

    var file = compat_fs.openFile(io, source.path, .{ .mode = .read_only, .allow_directory = false }) catch |err| {
        logger.err(SCOPE, "Failed to open local file '{s}': {}", .{ source.path, err });
        return err;
    };
    defer file.close(io);

    const stat = file.stat(io) catch |err| {
        logger.err(SCOPE, "Failed to stat local file '{s}': {}", .{ source.path, err });
        return err;
    };
    const content = compat_fs.readOpenFileAlloc(io, allocator, file, source_limits.MAX_CONTENT_BYTES) catch |err| {
        logger.err(SCOPE, "Failed to read local file '{s}': {}", .{ source.path, err });
        return err;
    };
    logger.info(SCOPE, "Loaded local file: {s} ({d} bytes)", .{ source.path, content.len });

    return .{
        .content = content,
        .identity = identityFromStat(stat),
    };
}

/// Reads the current file identity (`mtime_ns`, `size`, `inode`) for change detection.
pub fn getIdentity(io: std.Io, source: types.LocalSource) !types.LocalFileIdentity {
    var file = try compat_fs.openFile(io, source.path, .{ .mode = .read_only, .allow_directory = false });
    defer file.close(io);

    const stat = try file.stat(io);
    return identityFromStat(stat);
}
