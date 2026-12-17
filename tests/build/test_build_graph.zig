// Verifies target gates, host-execution predicates, configuration invalidation and cleanup boundaries offline.
const std = @import("std");
const paths = @import("build_test_paths");
const support = @import("support/fixture.zig");
const Fixture = support.Fixture;

test "build graph: native and explicit targets retain dependency, execution and filter contracts" {
    var f = try Fixture.init();
    defer f.deinit();
    for ([_][]const u8{ "build_support", "tests", "src", "config.json", "build.zig.zon", "deps.lock" }) |path| try f.copy(path);
    const project = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, paths.root ++ "/build.zig", f.arena.allocator(), .limited(1024 * 1024));
    try f.write("project.zig", project);
    try f.write("build.zig", @embedFile("fixtures/graph.zig"));

    const native_help = try f.success(&.{ paths.zig, "build", "--help", "-Dlocal-deps=false", "-Dexpected-native=true", "--prefix", try f.path("custom prefix") });
    try checkHelp(native_help.stdout);

    try f.tmp.dir().createDirPath(std.testing.io, "caller");
    const outside_help = try std.process.run(f.arena.allocator(), std.testing.io, .{
        .argv = &.{ paths.zig, "build", "--build-file", try f.path("build.zig"), "--help", "-Dlocal-deps=false", "-Dexpected-native=true" },
        .cwd = .{ .path = try f.path("caller") },
        .environ_map = &f.env,
    });
    errdefer std.debug.print("{s}\n{s}\n", .{ outside_help.stdout, outside_help.stderr });
    try std.testing.expect(outside_help.term.success());
    try checkHelp(outside_help.stdout);

    // -Dtest-filter must be accepted and repeatable.
    _ = try f.success(&.{ paths.zig, "build", "--help", "-Dlocal-deps=false", "-Dtest-filter=cache", "-Dtest-filter=rules" });

    for ([_][]const u8{ "x86_64-linux-musl", "riscv64-linux-gnu", "aarch64-windows-gnu", "x86_64-macos", "aarch64-macos" }, [_][]const u8{ "linux-x86_64-musl", "linux-riscv64-gnu", "windows-aarch64", "macos-x86_64", "macos-aarch64" }) |triple, name| {
        const a = f.arena.allocator();
        if (std.mem.endsWith(u8, triple, "-macos")) {
            _ = try f.success(&.{ paths.zig, "build", "--help", try a.print("-Dtarget={s}", .{triple}), try a.print("-Dexpected-gate=verify-deps-{s}", .{name}) });
            _ = try f.success(&.{ paths.zig, "build", "--help", try a.print("-Dtarget={s}", .{triple}), "-Dlocal-deps=false" });
        }
        try f.tmp.dir().createDirPath(std.testing.io, try a.print("deps/install/{s}", .{triple}));
        const help = try f.success(&.{ paths.zig, "build", "--help", try a.print("-Dtarget={s}", .{triple}), try a.print("-Dexpected-gate=verify-deps-{s}", .{name}) });
        try checkHelp(help.stdout);
    }

    _ = try f.success(&.{ paths.zig, "build", "--help", "-Dtarget=arm-linux-musleabihf", "-Dlocal-deps=false", "-Dexpected-full-static=true" });
    _ = try f.success(&.{ paths.zig, "build", "--help", "-Dtarget=x86_64-linux-gnu", "-Dlocal-deps=false", "-Doptimize=safe" });
    _ = try f.success(&.{ paths.zig, "build", "--help", "-Dtarget=x86_64-linux-gnu", "-Dcpu=haswell", "-Dexpected-cpu=haswell", "-Dexpected-gate=verify-deps-linux-x86_64-gnu" });

    try f.tmp.dir().createDirPath(std.testing.io, "sdk");
    _ = try f.success(&.{ paths.zig, "build", "--help", "-Dtarget=aarch64-macos", "-Dlocal-deps=false", "-Dsysroot=sdk", try f.arena.allocator().print("-Dexpected-sysroot={s}", .{try f.path("sdk")}) });

    // Format check and auto-format.
    try f.write("format_fixture.zig", "const value=1;\n");
    const invalid = try f.run(&.{ paths.zig, "build", "format", "-Dlocal-deps=false", "-Dfmt-check=true" });
    try support.failed(invalid);
    try support.contains(invalid.stderr, "non-conforming formatting");
    try std.testing.expectEqualStrings("const value=1;\n", try f.read("format_fixture.zig"));
    _ = try f.success(&.{ paths.zig, "build", "format", "-Dlocal-deps=false" });
    _ = try f.success(&.{ paths.zig, "build", "format", "-Dlocal-deps=false", "-Dfmt-check=true" });

    // Configuration cache invalidates when test files are added or removed.
    const args = &.{ paths.zig, "build", "--print-configuration-path", "-Dlocal-deps=false", "--cache-poison=disallowed" };
    const original = try f.success(args);
    try f.write("tests/modules/test_configure_added.zig", "// Configuration input fixture.\ntest \"added\" {}\n");
    const added = try f.success(args);
    try std.testing.expect(!std.mem.eql(u8, original.stdout, added.stdout));
    try f.tmp.dir().deleteFile(std.testing.io, "tests/modules/test_configure_added.zig");
    const restored = try f.success(args);
    try std.testing.expectEqualStrings(original.stdout, restored.stdout);

    // Fingerprint reflects live environment flags without configure-cache staleness.
    const fingerprint_args = &.{ paths.zig, "build", "deps-fingerprint", "-Dtarget=x86_64-linux-gnu", "-Dlocal-deps=false", "--cache-poison=disallowed" };
    try f.env.put("CFLAGS", "-DFIRST_BUILD=1");
    const first_flags = try f.success(fingerprint_args);
    try f.env.put("CFLAGS", "-DSECOND_BUILD=1");
    const second_flags = try f.success(fingerprint_args);
    try std.testing.expect(!std.mem.eql(u8, first_flags.stdout, second_flags.stdout));
    try f.env.put("CFLAGS", "-DFIRST_BUILD=1");
    try std.testing.expectEqualStrings(first_flags.stdout, (try f.success(fingerprint_args)).stdout);

    // Cleanup respects -Dsdk-dir and .local_cache/wizdns-sdk while preserving sibling SDKs and deps.lock.
    try f.env.put("ZIG_LOCAL_CACHE_DIR", try f.path("custom-local-cache"));
    try f.write("deps/sdk/keep", "default SDK");
    try f.write("custom sdk/final root/remove", "selected SDK");
    try f.write("custom sdk/sibling/keep", "sibling SDK");
    try f.write("custom-local-cache/wizdns-sdk/remove", "download cache");
    _ = try f.success(&.{ paths.zig, "build", "clean-deps", "-Dsdk-dir=custom sdk/final root", "-Dlocal-deps=false" });
    try std.testing.expectError(error.FileNotFound, f.read("custom sdk/final root/remove"));
    try std.testing.expectError(error.FileNotFound, f.read("custom-local-cache/wizdns-sdk/remove"));
    try std.testing.expectEqualStrings("default SDK", try f.read("deps/sdk/keep"));
    try std.testing.expectEqualStrings("sibling SDK", try f.read("custom sdk/sibling/keep"));
    _ = try f.read("deps.lock");

    try f.write("deps/sdk/x86_64-macos/MacOSX.sdk/marker", "x86 SDK");
    try f.write("deps/sdk/aarch64-macos/MacOSX.sdk/marker", "arm SDK");
    _ = try f.success(&.{ paths.zig, "build", "clean-deps", "-Dlocal-deps=false" });
    try std.testing.expectError(error.FileNotFound, f.read("deps/sdk/keep"));
    try std.testing.expectError(error.FileNotFound, f.read("deps/sdk/x86_64-macos/MacOSX.sdk/marker"));
    try std.testing.expectError(error.FileNotFound, f.read("deps/sdk/aarch64-macos/MacOSX.sdk/marker"));
    try std.testing.expectEqualStrings("sibling SDK", try f.read("custom sdk/sibling/keep"));
}

fn checkHelp(help: []const u8) !void {
    const start = (std.mem.indexOf(u8, help, "Steps:\n") orelse return error.MissingSteps) + "Steps:\n".len;
    const end = std.mem.indexOfPos(u8, help, start, "\n\n") orelse return error.MissingStepsEnd;
    var lines = std.mem.tokenizeScalar(u8, help[start..end], '\n');
    var count: usize = 0;
    var benchmarks: usize = 0;
    while (lines.next()) |line| {
        const entry = std.mem.trim(u8, line, " ");
        const separator = std.mem.indexOfScalar(u8, entry, ' ') orelse return error.MissingStepDescription;
        const name = entry[0..separator];
        const description = std.mem.trim(u8, entry[separator..], " ");
        try std.testing.expect(description.len > 0);
        if (std.mem.startsWith(u8, name, "bench")) {
            try std.testing.expectEqualStrings("bench", name);
            benchmarks += 1;
        }
        try std.testing.expect(!std.mem.startsWith(u8, name, "install"));
        try std.testing.expect(!std.mem.startsWith(u8, name, "uninstall"));
        for ([_][]const u8{ "linux", "windows", "macos", "x86_64", "aarch64" }) |platform| {
            try std.testing.expect(std.mem.indexOf(u8, name, platform) == null);
        }
        count += 1;
    }
    try std.testing.expectEqual(1, benchmarks);
    try std.testing.expect(count >= 15);
    try support.contains(help, "-Dtest-filter=");
}

test "build cleanup: cache deletion runs outside removed outputs and preserves sources and deps.lock" {
    var f = try Fixture.init();
    defer f.deinit();
    try f.env.put("ZIG_LOCAL_CACHE_DIR", try f.path(".zig-cache"));
    try f.copy("build_support");
    try f.write("build.zig",
        \\// Runs the production cleanup graph in an isolated checkout.
        \\const std = @import("std");
        \\const steps = @import("build_support/build_steps.zig");
        \\pub fn build(b: *std.Build) void {
        \\    steps.registerCleanup(b, "managed-sdk");
        \\}
    );
    try f.write("source-sentinel", "source");
    try f.write("deps.lock", "lock");
    for ([_][]const u8{ "clean", "clean-all" }) |command| {
        try f.write("zig-out/fixture", "output");
        try f.write("deps/install/fixture", "dependency");
        try f.write("managed-sdk/fixture", "SDK");
        _ = try f.success(&.{ paths.zig, "build", command });
        try std.testing.expectError(error.FileNotFound, f.read("zig-out/fixture"));
        try std.testing.expectEqualStrings("source", try f.read("source-sentinel"));
        try std.testing.expectEqualStrings("lock", try f.read("deps.lock"));
        try std.testing.expectError(error.FileNotFound, f.read(".zig-cache"));
        if (std.mem.eql(u8, command, "clean-all")) {
            try std.testing.expectError(error.FileNotFound, f.read("deps/install/fixture"));
            try std.testing.expectError(error.FileNotFound, f.read("managed-sdk/fixture"));
        } else {
            try std.testing.expectEqualStrings("dependency", try f.read("deps/install/fixture"));
            try std.testing.expectEqualStrings("SDK", try f.read("managed-sdk/fixture"));
        }
    }
}

test "build cleanup: unsafe SDK roots fail before removing any outputs or sources" {
    var f = try Fixture.init();
    defer f.deinit();
    try f.copy("build_support");
    try f.write("build.zig",
        \\// Exercises the shared cleanup destination guard in an isolated checkout.
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    @import("build_support/build_steps.zig").registerCleanup(b, b.option([]const u8, "sdk-dir", "SDK directory") orelse "sdk");
        \\}
    );
    try f.write("source-sentinel", "source");
    try f.write("zig-out/sentinel", "output");
    try f.write("deps/install/sentinel", "dependency");
    for ([_][]const u8{ "clean-deps", "clean-all" }) |command| {
        for ([_][]const u8{ ".", "sdk/..", f.root }) |dir| {
            try f.tmp.dir().createDirPath(std.testing.io, "sdk");
            const result = try f.run(&.{ paths.zig, "build", command, try f.arena.allocator().print("-Dsdk-dir={s}", .{dir}) });
            try support.failed(result);
            try support.contains(result.stderr, "UnsafeCleanupPath");
            try std.testing.expectEqualStrings("source", try f.read("source-sentinel"));
            try std.testing.expectEqualStrings("output", try f.read("zig-out/sentinel"));
            try std.testing.expectEqualStrings("dependency", try f.read("deps/install/sentinel"));
        }
    }
}
