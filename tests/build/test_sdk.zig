// Checks SDK selection and replacement failure isolation using only local archives.
const std = @import("std");
const sdk = @import("build_tools").sdk_tool;
const paths = @import("build_test_paths");
const support = @import("support/fixture.zig");

test "SDK manifest: newest matching architecture and checksum are selected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const selected = try sdk.selectManifest(arena.allocator(),
        \\[{"architectures":["arm64"],"darwin":"9.0","github_download_url":"older"},
        \\ {"architectures":["x86_64"],"darwin":"99.0"},
        \\ {"architectures":["ARM64"],"darwin":"24.0.0","github_download_url":"newer"}]
    , "arm64");
    try std.testing.expectEqualStrings("newer", selected.url.?);
    try std.testing.expectError(error.NoMatchingSdk, sdk.selectManifest(arena.allocator(), "[]", "arm64"));
    try std.testing.expectError(error.InvalidSdkManifest, sdk.selectManifest(arena.allocator(), "[42]", "arm64"));
}

test "SDK replacement: invalid digest extraction and ambiguity preserve the prior SDK" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try writeSdk(&f, "source/SDK bundle/MacOSX.sdk", "valid sdk\n");
    _ = try f.success(&.{ "tar", "-cJf", "sdk bundle.tar.xz", "-C", "source", "SDK bundle" });
    const args = &.{ paths.sdk_tool, "--arch", "arm64", "--triple", "aarch64-macos", "--sdk-dir", "sdk", "--cache-dir", "cache", "--tarball", try f.path("sdk bundle.tar.xz") };
    _ = try f.success(args);
    const installed = "sdk/marker";
    try std.testing.expectEqualStrings("valid sdk\n", try f.read(installed));
    const a = f.arena.allocator();
    const digest = try @import("build_tools").host_io.sha256File(std.testing.io, try f.path("sdk bundle.tar.xz"));
    try f.write("manifest.json", try a.print("[{{\"architectures\":[\"arm64\"],\"github_download_sha256sum\":\"{s}\"}}]", .{std.fmt.bytesToHex(digest, .lower)}));
    const checked = try std.mem.concat(a, []const u8, &.{ args, &.{ "--manifest-path", "manifest.json" } });
    _ = try f.success(checked);
    try f.write("manifest.json", "[{\"architectures\":[\"arm64\"],\"github_download_sha256sum\":\"0000000000000000000000000000000000000000000000000000000000000000\"}]");
    try support.failed(try f.run(checked));
    try std.testing.expectEqualStrings("valid sdk\n", try f.read(installed));
    try f.write("sdk bundle.tar.xz", "broken archive");
    try support.failed(try f.run(args));
    try std.testing.expectEqualStrings("valid sdk\n", try f.read(installed));
    try f.write("invalid/MacOSX.sdk/marker", "incomplete SDK");
    _ = try f.success(&.{ "tar", "-cJf", "sdk bundle.tar.xz", "-C", "invalid", "MacOSX.sdk" });
    const invalid_archive = try f.run(args);
    try support.failed(invalid_archive);
    try support.contains(invalid_archive.stderr, "Invalid macOS SDK");
    try std.testing.expectEqualStrings("valid sdk\n", try f.read(installed));
    try f.write("source/Second.sdk/marker", "ambiguous");
    _ = try f.success(&.{ "tar", "-cJf", "sdk bundle.tar.xz", "-C", "source", "." });
    const ambiguous = try f.run(args);
    try support.failed(ambiguous);
    try support.contains(ambiguous.stderr, "AmbiguousSdkArchive");
    try std.testing.expectEqualStrings("valid sdk\n", try f.read(installed));
    var output = try f.tmp.dir().openDir(std.testing.io, "sdk", .{ .iterate = true });
    defer output.close(std.testing.io);
    var iter = output.iterate();
    while (try iter.next(std.testing.io)) |entry| {
        try std.testing.expect(std.mem.eql(u8, entry.name, "marker") or std.mem.eql(u8, entry.name, "SDKSettings.json") or std.mem.eql(u8, entry.name, "usr") or std.mem.eql(u8, entry.name, "System"));
    }
}

test "SDK setup: automatic local downloads reuse installed SDKs and propagate failures" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("build_support");
    try f.write("build.zig", @embedFile("fixtures/sdk.zig"));
    try f.env.put("ZIG_LOCAL_CACHE_DIR", try f.path("local-cache"));
    const a = f.arena.allocator();
    for ([_][]const u8{ "x86_64", "aarch64" }, [_][]const u8{ "x86_64", "arm64" }) |arch, manifest_arch| {
        try writeSdk(&f, try a.print("source/{s}/MacOSX.sdk", .{arch}), arch);
        _ = try f.success(&.{ "tar", "-cJf", try a.print("{s} SDK #%.tar.xz", .{arch}), "-C", try a.print("source/{s}", .{arch}), "MacOSX.sdk" });
        const digest = try @import("build_tools").host_io.sha256File(std.testing.io, try f.path(try a.print("{s} SDK #%.tar.xz", .{arch})));
        try f.write(try a.print("{s}.json", .{arch}), try a.print("[{{\"architectures\":[\"{s}\"],\"github_download_url\":\"{s}\",\"github_download_sha256sum\":\"{s}\"}}]", .{ manifest_arch, try f.fileUrl(try a.print("{s} SDK #%.tar.xz", .{arch})), std.fmt.bytesToHex(digest, .lower) }));
        const target = try a.print("-Dtarget={s}-macos", .{arch});
        const root = try a.print("deps/sdk/{s}-macos/MacOSX.sdk", .{arch});
        try writeSdk(&f, root, "ignored managed SDK");
        _ = try f.success(&.{ paths.zig, "build", "sdk-ready", target, "-Dpretend-native=true" });
        try f.tmp.dir().deleteTree(std.testing.io, "deps/sdk");
        _ = try f.success(&.{ paths.zig, "build", "sdk-ready", target, "-Dsysroot=explicit-sdk" });
        try std.testing.expectError(error.FileNotFound, f.read("deps/sdk"));
        if (@import("builtin").os.tag == .macos and std.mem.eql(u8, arch, @tagName(@import("builtin").cpu.arch))) continue;
        const args = &.{ paths.zig, "build", "sdk-ready", target, try a.print("-Dsdk-manifest-url={s}", .{try f.fileUrl(try a.print("{s}.json", .{arch}))}) };
        _ = try f.success(args);
        const installed = try a.print("{s}/marker", .{root});
        try std.testing.expectEqualStrings(arch, try f.read(installed));
        const custom_root = try a.print("custom SDK {s}/final root", .{arch});
        const custom_args = try std.mem.concat(a, []const u8, &.{ args, &.{try a.print("-Dsdk-dir={s}", .{custom_root})} });
        _ = try f.success(custom_args);
        const custom_marker = try a.print("{s}/marker", .{custom_root});
        try std.testing.expectEqualStrings(arch, try f.read(custom_marker));
        try std.testing.expectError(error.FileNotFound, f.read(try a.print("{s}/{s}-macos/MacOSX.sdk/marker", .{ custom_root, arch })));
        // Remove all download sources: a second invocation must reuse the installed SDK offline.
        try f.tmp.dir().deleteFile(std.testing.io, try a.print("{s}.json", .{arch}));
        try f.tmp.dir().deleteFile(std.testing.io, try a.print("{s} SDK #%.tar.xz", .{arch}));
        try f.tmp.dir().deleteTree(std.testing.io, "local-cache/wizdns-sdk");
        _ = try f.success(args);
        _ = try f.success(custom_args);
        try std.testing.expectEqualStrings(arch, try f.read(installed));
        try std.testing.expectEqualStrings(arch, try f.read(custom_marker));
        try f.tmp.dir().deleteTree(std.testing.io, custom_root);
        try f.write(try a.print("{s}/sentinel", .{custom_root}), "preserve invalid root");
        const invalid_root = try f.run(custom_args);
        try support.failed(invalid_root);
        try support.contains(invalid_root.stderr, "Invalid macOS SDK");
        try std.testing.expectEqualStrings("preserve invalid root", try f.read(try a.print("{s}/sentinel", .{custom_root})));
        try f.tmp.dir().deleteTree(std.testing.io, "deps/sdk");
        try support.failed(try f.run(args));
        try std.testing.expectError(error.FileNotFound, f.read(installed));
    }
    _ = try f.success(&.{ paths.zig, "build", "sdk-ready", "-Dtarget=x86_64-linux-gnu" });
}

test "SDK download: missing checksums reject archives and preserve the installed SDK" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try writeSdk(&f, "source/MacOSX.sdk", "unchecked replacement");
    _ = try f.success(&.{ "tar", "-cJf", "sdk.tar.xz", "-C", "source", "MacOSX.sdk" });
    try writeSdk(&f, "sdk", "keep");
    for ([_][]const u8{ "", ",\"github_download_sha256sum\":\"\"" }) |checksum| {
        try f.write("manifest.json", try f.arena.allocator().print(
            "[{{\"architectures\":[\"arm64\"],\"github_download_url\":\"{s}\"{s}}}]",
            .{ try f.fileUrl("sdk.tar.xz"), checksum },
        ));
        const result = try f.run(&.{ paths.sdk_tool, "--arch", "arm64", "--triple", "aarch64-macos", "--sdk-dir", "sdk", "--cache-dir", "cache", "--manifest-path", "manifest.json" });
        try support.failed(result);
        try support.contains(result.stderr, "MissingSdkChecksum");
        try std.testing.expectEqualStrings("keep", try f.read("sdk/marker"));
        try std.testing.expectError(error.FileNotFound, f.read("cache/sdk.tar.xz"));
    }
}

fn writeSdk(f: *support.Fixture, root: []const u8, marker: []const u8) !void {
    const a = f.arena.allocator();
    try f.write(try a.print("{s}/marker", .{root}), marker);
    try f.write(try a.print("{s}/SDKSettings.json", .{root}), "{}");
    for ([_][]const u8{ "usr/include", "usr/lib", "System/Library/Frameworks" }) |suffix| {
        try f.tmp.dir().createDirPath(std.testing.io, try a.print("{s}/{s}", .{ root, suffix }));
    }
}

test "SDK concurrency: shared caches serialize and independent caches install without replacing the winner" {
    try concurrentPreparation(true);
    try concurrentPreparation(false);
}

fn concurrentPreparation(shared_cache: bool) !void {
    var f = try support.Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    try f.write("curl.zig", @embedFile("fixtures/sdk_curl.zig"));
    try f.tmp.dir().createDirPath(std.testing.io, "bin");
    const curl = comptime "bin/curl" ++ @import("builtin").target.exeFileExt();
    _ = try f.success(&.{ paths.zig, "build-exe", "curl.zig", "-Odebug", try a.print("-femit-bin={s}", .{curl}) });
    const prior_path = f.env.get("PATH") orelse "";
    try f.env.put("PATH", try a.print("{s}{c}{s}", .{ try f.path("bin"), std.Io.Dir.path.delimiter, prior_path }));
    try writeSdk(&f, "source/MacOSX.sdk", "shared SDK");
    _ = try f.success(&.{ "tar", "-cJf", "sdk #%.tar.xz", "-C", "source", "MacOSX.sdk" });
    const digest = try @import("build_tools").host_io.sha256File(std.testing.io, try f.path("sdk #%.tar.xz"));
    try f.write("manifest.json", try a.print("[{{\"architectures\":[\"arm64\"],\"github_download_url\":\"{s}\",\"github_download_sha256sum\":\"{s}\"}}]", .{ try f.fileUrl("sdk #%.tar.xz"), std.fmt.bytesToHex(digest, .lower) }));
    const executable = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, paths.sdk_tool, a);
    const args = &.{ executable, "--ensure", "--arch", "arm64", "--triple", "aarch64-macos", "--sdk-dir", "sdk", "--cache-dir", "cache", "--manifest-url", try f.fileUrl("manifest.json") };
    const first_stderr = try f.tmp.dir().createFile(std.testing.io, "first.stderr", .{});
    defer first_stderr.close(std.testing.io);
    var first = try std.process.spawn(std.testing.io, .{ .argv = args, .cwd = .{ .path = f.root }, .environ_map = &f.env, .stdin = .pipe, .stdout = .ignore, .stderr = .{ .file = first_stderr } });
    defer first.kill(std.testing.io);
    var ready = false;
    for (0..500) |_| {
        _ = f.tmp.dir().statFile(std.testing.io, "manifest-started", .{}) catch |err| switch (err) {
            error.FileNotFound => {
                try std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake);
                continue;
            },
            else => return err,
        };
        ready = true;
        break;
    }
    try std.testing.expect(ready);
    const cache_lock = try f.tmp.dir().createFile(std.testing.io, "cache/prepare.lock", .{ .read = true, .truncate = false });
    defer cache_lock.close(std.testing.io);
    try std.testing.expect(!try cache_lock.tryLock(std.testing.io, .exclusive));
    const second_stderr = try f.tmp.dir().createFile(std.testing.io, "second.stderr", .{});
    defer second_stderr.close(std.testing.io);
    const second_args = try a.dupe([]const u8, args);
    if (!shared_cache) for (second_args[0 .. second_args.len - 1], 0..) |arg, i| {
        if (std.mem.eql(u8, arg, "--cache-dir")) second_args[i + 1] = "independent-cache";
    };
    var second = try std.process.spawn(std.testing.io, .{ .argv = second_args, .cwd = .{ .path = f.root }, .environ_map = &f.env, .stdin = .pipe, .stdout = .ignore, .stderr = .{ .file = second_stderr } });
    defer second.kill(std.testing.io);
    if (!shared_cache) {
        var both_ready = false;
        for (0..500) |_| {
            const content = f.read("download-count") catch |err| switch (err) {
                error.LockViolation => {
                    try std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake);
                    continue;
                },
                else => return err,
            };
            if (std.mem.count(u8, content, "manifest\n") == 2) {
                both_ready = true;
                break;
            }
            try std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake);
        }
        try std.testing.expect(both_ready);
        try second.stdin.?.writeStreamingAll(std.testing.io, "r");
    } else try std.testing.expectEqualStrings("manifest\n", try f.read("download-count"));
    second.stdin.?.close(std.testing.io);
    second.stdin = null;
    try first.stdin.?.writeStreamingAll(std.testing.io, "r");
    first.stdin.?.close(std.testing.io);
    first.stdin = null;
    const first_term = try first.wait(std.testing.io);
    const second_term = try second.wait(std.testing.io);
    if (!first_term.success() or !second_term.success()) {
        std.debug.print("first: {s}\nsecond: {s}\n", .{ try f.read("first.stderr"), try f.read("second.stderr") });
        return error.ConcurrentSdkPreparationFailed;
    }
    const downloads = try f.read("download-count");
    const expected: usize = if (shared_cache) 1 else 2;
    try std.testing.expectEqual(expected, std.mem.count(u8, downloads, "manifest\n"));
    try std.testing.expectEqual(expected, std.mem.count(u8, downloads, "archive\n"));
    try std.testing.expectEqualStrings("shared SDK", try f.read("sdk/marker"));
}
