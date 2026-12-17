// Executes locked dependency resolution, synchronization, atomic builds and SHA-256 fingerprint verification.
const std = @import("std");
const builtin = @import("builtin");
const host = @import("host_io.zig");
const metadata = @import("deps_manifest.zig");
const recipe = @import("deps_recipe.zig");

pub fn main(init: std.process.Init) !void {
    const ctx = host.Context.init(init);
    const args = try init.minimal.args.toSlice(ctx.allocator);
    if (args.len < 3) return error.InvalidArguments;
    const command = args[1];
    const lock_path = args[2];

    if (std.mem.eql(u8, command, "resolve")) {
        var manifest: metadata.Manifest = undefined;
        if (args.len == 4) {
            manifest = try metadata.parse(try ctx.read(args[3]));
        } else if (args.len == 3) {
            for (metadata.dependency_specs, 0..) |spec, i| {
                manifest[i] = try metadata.select(spec, try ctx.capture(&.{ "git", "ls-remote", "--sort=-v:refname", spec.repo_url }));
            }
        } else return error.InvalidArguments;
        const contents = try metadata.render(ctx.allocator, manifest, true);
        _ = try metadata.parse(contents);
        try ctx.write(lock_path, contents);
        return;
    }

    const manifest = try metadata.parse(ctx.read(lock_path) catch |err| {
        std.debug.print("Missing dependency lockfile {s}; run: zig build deps-resolve\n", .{lock_path});
        return err;
    });

    if (std.mem.eql(u8, command, "fetch")) {
        if (args.len != 3) return error.InvalidArguments;
        for (metadata.dependency_specs, manifest) |spec, entry| {
            const dir = try ctx.print("deps/src/{s}", .{spec.name});
            if (!try ctx.exists(try ctx.print("{s}/.git", .{dir}))) {
                try ctx.run(&.{ "git", "init", "--quiet", dir });
                try ctx.run(&.{ "git", "-C", dir, "remote", "add", "origin", spec.repo_url });
            } else {
                if (try ctx.exists(try ctx.print("{s}/.git/index", .{dir}))) {
                    try ctx.run(&.{ "git", "-C", dir, "reset", "--hard", "--quiet" });
                }
                try ctx.run(&.{ "git", "-C", dir, "clean", "-fdx", "-q" });
            }
            _ = ctx.capture(&.{ "git", "-C", dir, "rev-parse", "--verify", "--quiet", try ctx.print("{s}^{{commit}}", .{entry.commit}) }) catch |err| blk: {
                if (err != error.CommandFailed) return err;
                try ctx.run(&.{ "git", "-C", dir, "fetch", "--quiet", "--depth=1", "--no-tags", "origin", entry.commit });
                break :blk "";
            };
            try ctx.run(&.{ "git", "-C", dir, "checkout", "--detach", "--quiet", entry.commit });
            if (!std.mem.eql(u8, entry.commit, try ctx.capture(&.{ "git", "-C", dir, "rev-parse", "HEAD" }))) return error.SourceMismatch;
            if (spec.needs_submodules) {
                try ctx.run(&.{ "git", "-C", dir, "submodule", "update", "--quiet", "--init", "--recursive", "--force", "--depth", "1" });
                try cleanSubmodules(ctx, dir);
            }
        }
        return;
    }

    if (args.len < 6) return error.InvalidArguments;
    const target = args[3];
    const triple = args[4];
    const sysroot = if (builtin.os.tag == .macos and std.mem.endsWith(u8, triple, "-macos") and std.mem.eql(u8, args[5], "none"))
        try ctx.capture(&.{ "xcrun", "--sdk", "macosx", "--show-sdk-path" })
    else
        args[5];
    const install = try ctx.print("deps/install/{s}", .{triple});
    const fingerprint = try makeFingerprint(ctx, manifest, target, triple, sysroot);

    if (std.mem.eql(u8, command, "fingerprint")) {
        const digest = host.sha256Bytes(fingerprint);
        var writer = std.Io.File.stdout().writer(init.io, &.{});
        try writer.interface.print("{s}\n", .{std.fmt.bytesToHex(digest, .lower)});
        return;
    }

    if (std.mem.eql(u8, command, "verify")) {
        if (!try valid(ctx, install, fingerprint)) {
            std.debug.print("Missing, incomplete or stale dependency artifacts; run: zig build deps -Dtarget={s}\n", .{triple});
            return error.InvalidDependencyArtifacts;
        }
        return;
    }

    if (!std.mem.eql(u8, command, "build") or args.len != 8) return error.InvalidArguments;
    if (try valid(ctx, install, fingerprint)) return;

    for (metadata.dependency_specs, manifest) |spec, entry| {
        const dir = try ctx.print("deps/src/{s}", .{spec.name});
        const actual = ctx.capture(&.{ "git", "-C", dir, "rev-parse", "HEAD" }) catch {
            std.debug.print("Cannot read dependency sources; run: zig build deps-fetch\n", .{});
            return error.MissingDependencySources;
        };
        if (!std.mem.eql(u8, actual, entry.commit)) {
            std.debug.print("Dependency {s} source does not match lockfile; run: zig build deps-fetch\n", .{spec.name});
            return error.SourceMismatch;
        }
        const changes = try ctx.capture(&.{ "git", "-C", dir, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none" });
        if (changes.len != 0) {
            std.debug.print("Dependency {s} has local source changes; run: zig build deps-fetch\n", .{spec.name});
            return error.DirtyDependencySources;
        }
        if (spec.needs_submodules) {
            const submodules = try ctx.capture(&.{ "git", "-C", dir, "submodule", "status", "--recursive" });
            var lines = std.mem.tokenizeScalar(u8, submodules, '\n');
            while (lines.next()) |line| {
                if (line[0] == '-' or line[0] == '+' or line[0] == 'U') return error.SourceMismatch;
            }
        }
    }

    try ctx.env.put("ZIG", args[7]);

    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(ctx.io, "deps/install");
    var nonce: [12]u8 = undefined;
    ctx.io.random(&nonce);
    const hex_nonce = std.fmt.bytesToHex(nonce, .lower);
    const stage = try ctx.print("deps/install/.stage-{s}-{s}", .{ triple, hex_nonce });
    const backup = try ctx.print("deps/install/.backup-{s}-{s}", .{ triple, hex_nonce });
    var keep_backup = false;
    defer cwd.deleteTree(ctx.io, stage) catch {};
    defer if (!keep_backup) cwd.deleteTree(ctx.io, backup) catch {};

    try recipe.build(ctx, triple, sysroot, args[6], stage);
    if (!try artifactsPresent(ctx, stage)) return error.IncompleteDependencyArtifacts;
    try ctx.write(try ctx.print("{s}/.wizdns-deps-fingerprint", .{stage}), fingerprint);

    const had_existing = try ctx.exists(install);
    if (had_existing) try cwd.rename(install, cwd, backup, ctx.io);
    cwd.rename(stage, cwd, install, ctx.io) catch |err| {
        if (had_existing) {
            cwd.rename(backup, cwd, install, ctx.io) catch {
                keep_backup = true;
                std.debug.print("Unable to restore previous dependencies; retained at {s}\n", .{backup});
            };
        }
        return err;
    };
}

fn makeFingerprint(ctx: host.Context, manifest: metadata.Manifest, target: []const u8, triple: []const u8, sysroot: []const u8) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    try out.writer.print("target {s}\ntriple {s}\nsysroot {s}\nzig {s}\n", .{ target, triple, sysroot, builtin.zig_version_string });
    const keys = [_][]const u8{ "MACOSX_DEPLOYMENT_TARGET", "CFLAGS", "CXXFLAGS", "ASMFLAGS", "ASM_NASMFLAGS", "LDFLAGS" };
    const labels = [_][]const u8{ "macos-deployment-target", "cflags", "cxxflags", "asmflags", "asm-nasmflags", "ldflags" };
    for (keys, labels) |key, label| {
        const value = ctx.env.get(key) orelse "";
        try out.writer.print("{s} {s}\n", .{ label, if (value.len == 0) "default" else value });
    }
    const sdk_file = try ctx.print("{s}/SDKSettings.json", .{sysroot});
    if (try ctx.exists(sdk_file)) {
        try out.writer.print("sdk-settings {s}\n", .{std.fmt.bytesToHex(host.sha256Bytes(try ctx.read(sdk_file)), .lower)});
    }
    try out.writer.writeAll(try metadata.render(ctx.allocator, manifest, false));
    for ([_][]const u8{
        "build_support/deps_manifest.zig",
        "build_support/deps_recipe.zig",
        "build_support/protocol_map.c",
        "build_support/protocol_tree_map.c",
        "build_support/protocol_priority_queue.c",
        "build_support/zig_tool.zig",
        "build_support/host_io.zig",
        "build_support/toolchains/zig.cmake",
    }) |path| {
        try out.writer.print("recipe {s} {s}\n", .{ path, std.fmt.bytesToHex(host.sha256Bytes(try ctx.read(path)), .lower) });
    }
    return out.toOwnedSlice();
}

fn valid(ctx: host.Context, install: []const u8, fingerprint: []const u8) !bool {
    const path = try ctx.print("{s}/.wizdns-deps-fingerprint", .{install});
    if (!try ctx.exists(path)) return false;
    if (!std.mem.eql(u8, fingerprint, try ctx.read(path))) return false;
    return artifactsPresent(ctx, install);
}

fn artifactsPresent(ctx: host.Context, install: []const u8) !bool {
    for (metadata.dependency_specs) |spec| for (spec.verify_files) |file| {
        const stat = std.Io.Dir.cwd().statFile(ctx.io, try ctx.print("{s}/{s}", .{ install, file }), .{}) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return false,
            else => return err,
        };
        if (stat.kind != .file) return false;
    };
    return true;
}

fn cleanSubmodules(ctx: host.Context, dir: []const u8) !void {
    const entries = try ctx.capture(&.{ "git", "-C", dir, "ls-files", "--stage", "-z" });
    var iter = std.mem.tokenizeScalar(u8, entries, 0);
    while (iter.next()) |entry| {
        if (!std.mem.startsWith(u8, entry, "160000 ")) continue;
        const tab = std.mem.indexOfScalar(u8, entry, '\t') orelse return error.InvalidSubmodule;
        const subdir = try ctx.print("{s}/{s}", .{ dir, entry[tab + 1 ..] });
        try ctx.run(&.{ "git", "-C", subdir, "reset", "--hard", "--quiet" });
        try ctx.run(&.{ "git", "-C", subdir, "clean", "-fdx", "-q" });
        try cleanSubmodules(ctx, subdir);
    }
}
