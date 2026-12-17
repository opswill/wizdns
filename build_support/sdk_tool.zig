// Prepares SDK archives with native manifest validation, hashing and replacement rollback.
const std = @import("std");
const Context = @import("host_io.zig").Context;
pub const Selection = struct { url: ?[]const u8 = null, sha256: ?[]const u8 = null, version: [4]u32 = @splat(0) };
pub fn selectManifest(a: std.mem.Allocator, data: []const u8, arch: []const u8) !Selection {
    const parsed = try std.json.parseFromSlice(std.json.Value, a, data, .{ .allocate = .alloc_always });
    // The tool allocator owns the selected strings for its lifetime.
    const entries = if (parsed.value == .array) parsed.value.array.items else &.{parsed.value};
    var selected: ?Selection = null;
    for (entries) |entry| {
        if (entry != .object) return error.InvalidSdkManifest;
        const architectures = entry.object.get("architectures") orelse continue;
        if (architectures != .array) return error.InvalidSdkManifest;
        const matches = for (architectures.array.items) |value| {
            if (value != .string) return error.InvalidSdkManifest;
            if (std.ascii.eqlIgnoreCase(value.string, arch)) break true;
        } else false;
        if (!matches) continue;
        var candidate: Selection = .{};
        if (entry.object.get("darwin")) |value| {
            if (value != .string) return error.InvalidSdkManifest;
            var parts = std.mem.splitScalar(u8, value.string, '.');
            var index: usize = 0;
            while (parts.next()) |part| : (index += 1) {
                if (index == candidate.version.len) return error.InvalidSdkManifest;
                candidate.version[index] = std.fmt.parseInt(u32, part, 10) catch return error.InvalidSdkManifest;
            }
        }
        inline for (.{ .{ "github_download_url", "url" }, .{ "github_download_sha256sum", "sha256" } }) |field| {
            if (entry.object.get(field[0])) |value| {
                if (value != .string) return error.InvalidSdkManifest;
                if (value.string.len != 0) @field(candidate, field[1]) = value.string;
            }
        }
        if (selected == null or std.mem.order(u32, &candidate.version, &selected.?.version) != .lt) selected = candidate;
    }
    return selected orelse error.NoMatchingSdk;
}
pub fn main(init: std.process.Init) !void {
    const ctx = Context.init(init);
    const args = try init.minimal.args.toSlice(ctx.allocator);
    var options: std.StringHashMap([]const u8) = .init(ctx.allocator);
    var ensure = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--ensure")) {
            ensure = true;
            continue;
        }
        const name = args[i];
        const recognized = for ([_][]const u8{ "--arch", "--triple", "--sdk-dir", "--cache-dir", "--manifest-url", "--manifest-path", "--tarball" }) |known| {
            if (std.mem.eql(u8, name, known)) break true;
        } else false;
        if (!recognized or i + 1 == args.len or args[i + 1].len == 0) return error.InvalidArguments;
        i += 1;
        try options.put(name, args[i]);
    }
    const arch = options.get("--arch") orelse return error.MissingArchitecture;
    const triple = options.get("--triple") orelse return error.MissingTriple;
    if (!(std.mem.eql(u8, arch, "arm64") and std.mem.eql(u8, triple, "aarch64-macos")) and !(std.mem.eql(u8, arch, "x86_64") and std.mem.eql(u8, triple, "x86_64-macos"))) return error.UnsupportedSdkTarget;
    const cache = options.get("--cache-dir") orelse return error.MissingCacheDirectory;
    const cwd = std.Io.Dir.cwd();
    const destination = try std.Io.Dir.path.resolveAlloc(ctx.allocator, &.{
        try cwd.realPathFileAlloc(ctx.io, ".", ctx.allocator),
        options.get("--sdk-dir") orelse return error.MissingSdkDirectory,
    });
    try cwd.createDirPath(ctx.io, cache);
    const lock = try cwd.createFile(ctx.io, try ctx.print("{s}/prepare.lock", .{cache}), .{ .read = true, .truncate = false });
    defer lock.close(ctx.io);
    try lock.lock(ctx.io, .exclusive);
    defer lock.unlock(ctx.io);
    if (ensure and try ctx.exists(destination)) {
        try validateSdk(ctx, destination);
        return;
    }
    const out = std.Io.Dir.path.dirname(destination) orelse return error.InvalidSdkDirectory;
    try cwd.createDirPath(ctx.io, out);
    var selection: Selection = .{};
    if (options.get("--manifest-url")) |url| {
        if (options.contains("--manifest-path")) return error.ConflictingManifestSources;
        const path = try ctx.print("{s}/manifest.json", .{cache});
        try download(ctx, url, path);
        selection = try selectManifest(ctx.allocator, try ctx.read(path), arch);
    } else if (options.get("--manifest-path")) |path| selection = try selectManifest(ctx.allocator, try ctx.read(path), arch);
    const archive = options.get("--tarball") orelse blk: {
        if (selection.sha256 == null) return error.MissingSdkChecksum;
        const path = try ctx.print("{s}/sdk.tar.xz", .{cache});
        try download(ctx, selection.url orelse return error.MissingSdkArchiveUrl, path);
        break :blk path;
    };
    if (selection.sha256) |expected| {
        var digest: [32]u8 = undefined;
        if (expected.len != 64) return error.InvalidSdkChecksum;
        _ = std.fmt.hexToBytes(&digest, expected) catch return error.InvalidSdkChecksum;
        if (!std.mem.eql(u8, &digest, &try @import("host_io.zig").sha256File(ctx.io, archive))) return error.SdkChecksumMismatch;
    }
    var random: [12]u8 = undefined;
    ctx.io.random(&random);
    const temporary = try ctx.print("{s}/.extract.{s}", .{ out, std.fmt.bytesToHex(random, .lower) });
    const unpack = try ctx.print("{s}/unpack", .{temporary});
    const backup = try ctx.print("{s}/previous", .{temporary});
    var preserve_backup = false;
    defer if (!preserve_backup) cwd.deleteTree(ctx.io, temporary) catch {};
    try cwd.createDirPath(ctx.io, unpack);
    const archive_file = try cwd.openFile(ctx.io, archive, .{});
    defer archive_file.close(ctx.io);
    // Let the OS handle paths so MSYS and native tar receive the same stream and working directory.
    var extractor = try std.process.spawn(ctx.io, .{
        .argv = &.{ "tar", "-xJf", "-" },
        .cwd = .{ .path = unpack },
        .stdin = .{ .file = archive_file },
        .environ_map = ctx.env,
    });
    defer extractor.kill(ctx.io);
    const extracted = try extractor.wait(ctx.io);
    if (!extracted.success()) {
        std.debug.print("Command failed ({any}): tar\n", .{extracted});
        return error.CommandFailed;
    }
    var found: ?[]const u8 = null;
    try findSdk(ctx, unpack, 1, &found);
    const source = found orelse return error.MissingSdkDirectoryInArchive;
    try validateSdk(ctx, source);
    if (ensure) {
        cwd.renamePreserve(source, cwd, destination, ctx.io) catch |err| switch (err) {
            error.PathAlreadyExists, error.AccessDenied => {
                if (!try ctx.exists(destination)) return err;
                try validateSdk(ctx, destination);
            },
            else => return err,
        };
        return;
    }
    const existing = try ctx.exists(destination);
    if (existing) try cwd.rename(destination, cwd, backup, ctx.io);
    cwd.rename(source, cwd, destination, ctx.io) catch |err| {
        if (existing) cwd.rename(backup, cwd, destination, ctx.io) catch {
            preserve_backup = true;
            std.debug.print("Unable to restore SDK; previous SDK retained at {s}\n", .{backup});
        };
        return err;
    };
}
fn validateSdk(ctx: Context, path: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const settings = try ctx.print("{s}/SDKSettings.json", .{path});
    const stat = cwd.statFile(ctx.io, settings, .{}) catch |err| {
        std.debug.print("Invalid macOS SDK {s}: SDKSettings.json: {t}\n", .{ path, err });
        return err;
    };
    if (stat.kind != .file) return error.InvalidSdkDirectory;
    for ([_][]const u8{ "usr/include", "usr/lib", "System/Library/Frameworks" }) |name| {
        var dir = cwd.openDir(ctx.io, try ctx.print("{s}/{s}", .{ path, name }), .{}) catch |err| {
            std.debug.print("Invalid macOS SDK {s}: {s}: {t}\n", .{ path, name, err });
            return err;
        };
        dir.close(ctx.io);
    }
}
fn download(ctx: Context, url: []const u8, path: []const u8) !void {
    var nonce: [12]u8 = undefined;
    ctx.io.random(&nonce);
    // An interrupted downloader must not share its staging file with a later preparation.
    const pending = try ctx.print("{s}.download.{s}", .{ path, std.fmt.bytesToHex(nonce, .lower) });
    defer std.Io.Dir.cwd().deleteFile(ctx.io, pending) catch {};
    try ctx.run(&.{ "curl", "--fail", "--silent", "--show-error", "--location", url, "--output", pending });
    try std.Io.Dir.cwd().rename(pending, .cwd(), path, ctx.io);
}
fn findSdk(ctx: Context, path: []const u8, depth: u8, found: *?[]const u8) !void {
    var dir = try std.Io.Dir.cwd().openDir(ctx.io, path, .{ .iterate = true });
    defer dir.close(ctx.io);
    var iter = dir.iterate();
    while (try iter.next(ctx.io)) |entry| {
        if (entry.kind != .directory) continue;
        const child = try ctx.print("{s}/{s}", .{ path, entry.name });
        if (std.mem.endsWith(u8, entry.name, ".sdk")) {
            if (found.* != null) return error.AmbiguousSdkArchive;
            found.* = child;
        } else if (depth != 0) try findSdk(ctx, child, depth - 1, found);
    }
}
