// Packages installed target artifacts into deterministic archives and SHA-256 checksums.
const std = @import("std");
const host = @import("host_io.zig");
const HostTools = @import("tools.zig").HostTools;

pub fn register(b: *std.Build, tools: HostTools, selected_name: []const u8, selected_build: *std.Build.Step) void {
    const selected = b.step("package", "Build selected target and write releases/wizdns-<target>.tar.gz and checksum (-Dtarget; default: native, debug)");
    const selected_run = b.addRunArtifact(tools.package);
    selected_run.addArg(selected_name);
    selected_run.addDirectoryArg(b.graph.path(.install_bin, ""));
    selected_run.has_side_effects = true;
    selected_run.setCwd(b.path("."));
    selected_run.step.dependOn(selected_build);
    selected.dependOn(&selected_run.step);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    if (args.len != 3) return error.InvalidArguments;
    const target_name = args[1];
    if (target_name.len == 0 or std.mem.eql(u8, target_name, ".") or std.mem.eql(u8, target_name, "..") or std.mem.indexOfAny(u8, target_name, "/\\:\r\n") != null) {
        return error.InvalidTargetName;
    }

    // Keep the inter-process lock outside releases/ so releases/ contains only finished archives and checksums.
    const root_abs = try cwd.realPathFileAlloc(io, ".", allocator);
    const lock_key = host.sha256Bytes(try allocator.print("{s}|{s}", .{ root_abs, target_name }));
    const lock_dir = try host.tempDir(init.environ_map);
    const lock_path = try std.Io.Dir.path.join(allocator, &.{
        lock_dir,
        try allocator.print("wizdns-package-{s}.lock", .{std.fmt.bytesToHex(lock_key[0..12], .lower)}),
    });
    const lock = try cwd.createFile(io, lock_path, .{ .read = true, .truncate = false });
    defer lock.close(io);
    try lock.lock(io, .exclusive);
    defer lock.unlock(io);

    try cwd.createDirPath(io, "releases");
    const archive_name = try allocator.print("wizdns-{s}.tar.gz", .{target_name});
    const archive_path = try allocator.print("releases/{s}", .{archive_name});
    const checksum_path = try allocator.print("{s}.sha256", .{archive_path});
    const old_archive = try existingFile(io, archive_path);
    const old_checksum = try existingFile(io, checksum_path);

    var nonce: [12]u8 = undefined;
    io.random(&nonce);
    const stage = try allocator.print("releases/.package-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    try cwd.createDir(io, stage, .default_dir);
    var preserve_backups = false;
    defer if (!preserve_backups) cwd.deleteTree(io, stage) catch {};

    const staged_archive = try allocator.print("{s}/archive", .{stage});
    const staged_checksum = try allocator.print("{s}/checksum", .{stage});
    const archive_backup = try allocator.print("{s}/previous-archive", .{stage});
    const checksum_backup = try allocator.print("{s}/previous-checksum", .{stage});

    try writeArchive(io, allocator, args[2], target_name, staged_archive);
    const digest = try host.sha256File(io, staged_archive);
    const hex = std.fmt.bytesToHex(digest, .lower);
    try writeFileAtomic(io, staged_checksum, try allocator.print("{s}  {s}\n", .{ &hex, archive_name }));

    var backed_archive = false;
    var backed_checksum = false;
    var installed_archive = false;
    errdefer {
        if (installed_archive) cwd.deleteFile(io, archive_path) catch |err| {
            preserve_backups = true;
            std.debug.print("Unable to remove incomplete package {s}: {t}\n", .{ archive_path, err });
        };
        if (backed_archive) restore(io, archive_backup, archive_path) catch {
            preserve_backups = true;
        };
        if (backed_checksum) restore(io, checksum_backup, checksum_path) catch {
            preserve_backups = true;
        };
        if (preserve_backups) std.debug.print("Package recovery directory retained at {s}\n", .{stage});
    }

    if (old_archive) {
        try cwd.rename(archive_path, cwd, archive_backup, io);
        backed_archive = true;
    }
    if (old_checksum) {
        try cwd.rename(checksum_path, cwd, checksum_backup, io);
        backed_checksum = true;
    }
    try cwd.rename(staged_archive, cwd, archive_path, io);
    installed_archive = true;
    try cwd.rename(staged_checksum, cwd, checksum_path, io);
}

fn existingFile(io: std.Io, path: []const u8) !bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    if (stat.kind != .file) return error.InvalidPackageDestination;
    return true;
}

fn restore(io: std.Io, backup: []const u8, path: []const u8) !void {
    std.Io.Dir.cwd().rename(backup, .cwd(), path, io) catch |err| {
        std.debug.print("Unable to restore {s} from {s}: {t}\n", .{ path, backup, err });
        return err;
    };
}

fn writeFileAtomic(io: std.Io, path: []const u8, contents: []const u8) !void {
    var file = try std.Io.Dir.cwd().createFileAtomic(io, path, .{ .replace = true });
    defer file.deinit(io);
    var writer = file.file.writer(io, &.{});
    try writer.interface.writeAll(contents);
    try file.replace(io);
}

fn writeArchive(io: std.Io, allocator: std.mem.Allocator, source_dir: []const u8, root_name: []const u8, archive_path: []const u8) !void {
    const cwd = std.Io.Dir.cwd();

    var archive_file = try cwd.createFileAtomic(io, archive_path, .{ .replace = true });
    defer archive_file.deinit(io);

    var archive_buffer: [64 * 1024]u8 = undefined;
    var archive_writer = archive_file.file.writer(io, &archive_buffer);

    var gzip_buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var gzip = try std.compress.flate.Compress.init(
        &archive_writer.interface,
        &gzip_buffer,
        .gzip,
        .default,
    );

    var tar_writer: std.tar.Writer = .{ .underlying_writer = &gzip.writer };
    try tar_writer.setRoot(root_name);

    var root = try cwd.openDir(io, source_dir, .{ .iterate = true });
    defer root.close(io);
    try addDirectoryToTar(io, allocator, &tar_writer, root, "");

    try tar_writer.finishPedantically();
    try gzip.finish();
    try archive_writer.interface.flush();
    try archive_file.replace(io);
}

const ArchiveEntry = struct {
    name: []const u8,
    kind: std.Io.File.Kind,
};

fn addDirectoryToTar(io: std.Io, allocator: std.mem.Allocator, tar_writer: *std.tar.Writer, dir: std.Io.Dir, prefix: []const u8) !void {
    var entries: std.ArrayList(ArchiveEntry) = .empty;
    defer {
        for (entries.items) |entry| allocator.free(entry.name);
        entries.deinit(allocator);
    }

    var iter = dir.iterate();
    while (try iter.next(io)) |entry| {
        const name = try allocator.dupe(u8, entry.name);
        errdefer allocator.free(name);
        try entries.append(allocator, .{ .name = name, .kind = entry.kind });
    }
    std.mem.sort(ArchiveEntry, entries.items, {}, lessThanArchiveEntry);

    for (entries.items) |entry| {
        switch (entry.kind) {
            .file => {
                var file = try dir.openFile(io, entry.name, .{});
                defer file.close(io);
                var file_buffer: [64 * 1024]u8 = undefined;
                var reader = file.reader(io, &file_buffer);
                const archive_path = try joinArchivePath(allocator, prefix, entry.name);
                defer allocator.free(archive_path);
                const stat = try file.stat(io);
                // Normalize permissions across hosts so umask differences never alter archive hashes.
                const is_exec = if (std.Io.File.Permissions.has_executable_bit)
                    (stat.permissions.toMode() & 0o111) != 0
                else
                    (std.mem.eql(u8, entry.name, "wizdns") or std.mem.eql(u8, entry.name, "wizdns.exe"));
                const mode: u32 = if (is_exec) 0o755 else 0o644;
                try tar_writer.writeFileStream(archive_path, stat.size, &reader.interface, .{ .mode = mode });
            },
            .directory => {
                var child = try dir.openDir(io, entry.name, .{ .iterate = true });
                defer child.close(io);
                const archive_path = try joinArchivePath(allocator, prefix, entry.name);
                defer allocator.free(archive_path);
                try tar_writer.writeDir(archive_path, .{ .mode = 0o755 });
                try addDirectoryToTar(io, allocator, tar_writer, child, archive_path);
            },
            else => return error.UnsupportedArchiveEntry,
        }
    }
}

fn lessThanArchiveEntry(_: void, lhs: ArchiveEntry, rhs: ArchiveEntry) bool {
    return std.mem.lessThan(u8, lhs.name, rhs.name);
}

fn joinArchivePath(allocator: std.mem.Allocator, prefix: []const u8, name: []const u8) ![]u8 {
    if (prefix.len == 0) return try allocator.dupe(u8, name);
    return try allocator.print("{s}/{s}", .{ prefix, name });
}
