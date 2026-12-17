// Registers cleanup steps and shared configuration path helpers.
const std = @import("std");

pub fn registerCleanup(b: *std.Build, sdk_dir: []const u8) void {
    const sdk_cache = b.graph.path(.local_cache, "wizdns-sdk");
    const outputs = &.{ "zig-out", ".zig-cache" };
    const deps = &.{ "deps/build", "deps/install" };

    cleanStep(b, "clean", "Delete zig-out/ and .zig-cache/ (keeps dependencies, deps.lock and releases; ignores --prefix)", outputs, null);

    const dependency_outputs = std.mem.concat(b.allocator, []const u8, &.{ deps, &.{sdk_dir} }) catch @panic("OOM");
    cleanStep(b, "clean-deps", "Delete dependency builds/installs, managed SDK directory and SDK download cache (keeps sources and deps.lock)", dependency_outputs, sdk_cache);

    const all = std.mem.concat(b.allocator, []const u8, &.{ deps, &.{ sdk_dir, "deps/src", "releases" }, outputs }) catch @panic("OOM");
    cleanStep(b, "clean-all", "Delete local outputs/caches, dependency sources/builds, managed SDKs and releases (keeps deps.lock and global Zig cache)", all, sdk_cache);
}

fn cleanStep(b: *std.Build, name: []const u8, description: []const u8, paths: []const []const u8, extra_lazy: ?std.Build.LazyPath) void {
    const step = b.step(name, description);
    // Run the cleanup helper from global cache so deleting .zig-cache never locks the running binary on Windows.
    const remove = b.addRunFile(.zig_exe);
    remove.addArg("run");
    remove.addFileArg(b.path("build_support/clean_tool.zig"));
    remove.addArg("--zig-lib-dir");
    remove.addDirectoryArg(std.Build.LazyPath.zig_lib);
    for ([_][]const u8{ "--cache-dir", "--global-cache-dir" }) |flag| {
        remove.addArg(flag);
        remove.addDirectoryArg(b.graph.path(.global_cache, ""));
    }
    remove.addArg("--");
    remove.addArgs(paths);
    if (extra_lazy) |lazy| remove.addDirectoryArg(lazy);
    remove.has_side_effects = true;
    remove.setName(name);
    remove.setCwd(b.path("."));
    step.dependOn(&remove.step);
}

pub fn rootPath(b: *std.Build, path: []const u8) []const u8 {
    if (std.Io.Dir.path.isAbsolute(path)) return path;
    return b.root.joinString(b.allocator, path) catch @panic("OOM");
}

pub fn dirExists(path: []const u8) bool {
    var dir = std.Io.Dir.cwd().openDir(std.Options.debug_io, path, .{}) catch return false;
    dir.close(std.Options.debug_io);
    return true;
}
