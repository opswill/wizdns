// Prints live build environment and dependency diagnostics.
const std = @import("std");
const builtin = @import("builtin");
const host = @import("host_io.zig");

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len < 10) return error.InvalidArguments;
    const local_deps = args[6].len != 0;
    const lock_path = args[8];
    const target_arch = args[9];

    print(init.io, "host triple: {s}\ntarget triple: {s}\ncpu model: {s}\nzig version: {s}\n", .{
        try allocator.print("{s}-{s}{s}", .{ @tagName(builtin.cpu.arch), @tagName(builtin.os.tag), if (builtin.abi == .none) "" else "-" ++ @tagName(builtin.abi) }),
        args[1],
        args[2],
        builtin.zig_version_string,
    });
    print(init.io, "wizdns version: {s}\noptimize: {s}\nlink: {s}\ndependencies: {s}\n", .{
        args[3], args[4], args[5], if (local_deps) args[6] else "system search paths",
    });
    if (args[7].len != 0) printDirStatus(init.io, "sysroot", args[7]) else print(init.io, "sysroot: platform default\n", .{});

    for ([_][]const u8{ "zig", "cmake", "git", "tar" }) |name| try printToolStatus(init, name, null);
    try printToolStatus(init, "ninja", if (builtin.os.tag == .windows) null else "make");
    try printToolStatus(init, "curl", null);
    if (std.mem.eql(u8, target_arch, "x86_64")) try printToolStatus(init, "nasm", null);

    if (local_deps) printDirStatus(init.io, "target deps", args[6]);
    const resolved = readDependencyManifest(init, lock_path);
    const installed = if (local_deps) readDependencyManifest(init, try allocator.print("{s}/.wizdns-deps-fingerprint", .{args[6]})) else null;
    for (args[10..]) |name| {
        const requested = dependencyMetadata(resolved, name);
        const built = dependencyMetadata(installed, name);
        print(init.io, "dep {s}: version={s} locked={s} installed={s}\n", .{
            name,
            if (requested) |m| m.version orelse "unavailable" else "unavailable",
            if (requested) |m| m.commit else "unavailable",
            if (built) |m| m.commit else if (local_deps) "unavailable" else "not selected",
        });
    }
}

fn printToolStatus(init: std.process.Init, preferred: []const u8, fallback: ?[]const u8) !void {
    const allocator = init.arena.allocator();
    if (try host.findExecutableOnPath(init.io, allocator, init.environ_map, preferred)) |path| {
        print(init.io, "tool {s}: present ({s})\n", .{ preferred, path });
    } else if (fallback) |name| {
        if (try host.findExecutableOnPath(init.io, allocator, init.environ_map, name)) |path| {
            print(init.io, "tool {s}: present ({s})\n", .{ name, path });
        } else print(init.io, "tool {s}/{s}: missing\n", .{ preferred, name });
    } else print(init.io, "tool {s}: missing\n", .{preferred});
}

fn printDirStatus(io: std.Io, label: []const u8, path: []const u8) void {
    const dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch {
        print(io, "{s}: missing ({s})\n", .{ label, path });
        return;
    };
    dir.close(io);
    print(io, "{s}: present ({s})\n", .{ label, path });
}

fn readDependencyManifest(init: std.process.Init, path: []const u8) ?[]u8 {
    return std.Io.Dir.cwd().readFileAlloc(init.io, path, init.arena.allocator(), .limited(64 * 1024)) catch |err| {
        print(init.io, "dependency metadata {s}: {s}\n", .{ path, @errorName(err) });
        return null;
    };
}

const DependencyMetadata = struct { commit: []const u8, version: ?[]const u8 };

fn dependencyMetadata(manifest: ?[]const u8, name: []const u8) ?DependencyMetadata {
    var lines = std.mem.tokenizeScalar(u8, manifest orelse return null, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t\r");
        if (std.mem.eql(u8, fields.next() orelse continue, name)) return .{
            .commit = fields.next() orelse return null,
            .version = fields.next(),
        };
    }
    return null;
}

fn print(io: std.Io, comptime format: []const u8, args: anytype) void {
    var writer = std.Io.File.stdout().writerStreaming(io, &.{});
    writer.interface.print(format, args) catch |err| std.debug.panic("doctor output failed: {t}", .{err});
}
