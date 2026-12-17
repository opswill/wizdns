// Parses build, target, SDK, dependency and test options.
const std = @import("std");
const compilation = @import("compilation.zig");
const build_steps = @import("build_steps.zig");
const sdk = @import("sdk.zig");
const targets = @import("targets.zig");
const package = @import("../build.zig.zon");

const default_sdk_manifest_url = "https://raw.githubusercontent.com/joseluisq/macosx-sdks/refs/heads/master/macosx_sdks.json";
pub const default_deps_lock = "deps.lock";

pub const Options = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    fmt_check: bool,
    sysroot: ?[]const u8,
    sdk: sdk.Options,
    build_config: compilation.BuildConfig,
    deps_lock_path: []const u8,
    test_timeout: u32,
    test_filters: []const []const u8,
};

pub fn parse(b: *std.Build) Options {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const version = b.option([]const u8, "version", "Version reported by the binary and metrics (default: build.zig.zon)") orelse package.version;

    const sdk_manifest_url = b.option([]const u8, "sdk-manifest-url", "SDK manifest URL used automatically for macOS cross-compilation") orelse default_sdk_manifest_url;
    const sdk_dir_opt = b.option(
        []const u8,
        "sdk-dir",
        "Final extracted SDK directory (default: deps/sdk/<arch>-macos/MacOSX.sdk)",
    );
    const sdk_dir = if (sdk_dir_opt) |path|
        std.Io.Dir.path.resolveAlloc(b.allocator, &.{ build_steps.rootPath(b, "."), path }) catch @panic("OOM")
    else
        null;

    const sysroot_opt = b.option(
        []const u8,
        "sysroot",
        "External SDK/sysroot path shared by dependencies and macOS builds/tests",
    );
    const sysroot_norm_opt: ?[]const u8 = if (sysroot_opt) |sysroot| blk: {
        const path = build_steps.rootPath(b, sysroot);
        b.dependOnDirectoryMetadata(b.graph.cwdRelativePath(path));
        if (!build_steps.dirExists(path)) std.process.fatal("Invalid sysroot directory: {s}", .{path});
        break :blk path;
    } else null;

    const use_local_deps = b.option(bool, "local-deps", "Use and verify target archives in deps/install/<triple> (default: true; false uses matching system libraries)") orelse true;
    const strip = b.option(bool, "strip", "Strip product symbols (default: false for debug, true otherwise)") orelse (optimize != .debug);
    const lto = b.option(bool, "lto", "Enable product LTO (default: non-debug except macOS/Windows; unsupported there)");
    const deps_lock_opt = b.option([]const u8, "deps-lock", "Dependency lockfile path (default: deps.lock)");
    const deps_lock_path = if (deps_lock_opt) |path|
        if (std.Io.Dir.path.isAbsolute(path)) path else build_steps.rootPath(b, path)
    else
        build_steps.rootPath(b, default_deps_lock);

    const test_timeout = b.option(u32, "test-timeout", "Maximum seconds per test suite process (default: 600)") orelse 600;
    if (test_timeout == 0) std.process.fatal("test-timeout must be positive", .{});
    const test_filters = b.option([]const []const u8, "test-filter", "Run only tests whose full name contains this substring (repeatable)") orelse &.{};

    return .{
        .target = target,
        .optimize = optimize,
        .fmt_check = b.option(bool, "fmt-check", "Check formatting without modifying files (default: false)") orelse false,
        .sysroot = sysroot_norm_opt,
        .sdk = .{
            .manifest_url = sdk_manifest_url,
            .sdk_dir = sdk_dir,
        },
        .deps_lock_path = deps_lock_path,
        .test_timeout = test_timeout,
        .test_filters = test_filters,
        .build_config = .{
            .version = version,
            .use_local_deps = use_local_deps,
            .local_deps_path = b.fmt("deps/install/{s}", .{targets.targetTriple(b, target.result)}),
            .strip = strip,
            .lto = lto,
        },
    };
}
