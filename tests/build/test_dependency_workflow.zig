// Exercises locked resolution, exact local fetches, SHA-256 fingerprints and atomic dependency builds.
const std = @import("std");
const metadata = @import("build_tools").deps_manifest;
const paths = @import("build_test_paths");
const support = @import("support/fixture.zig");

const commit = "0123456789abcdef0123456789abcdef01234567";

fn manifest(a: std.mem.Allocator) ![]const u8 {
    return metadata.render(a, @splat(.{ .commit = commit, .version = "v1.0" }), true);
}

test "dependency manifest: canonical identity rejects malformed or incomplete locks" {
    var f = try support.Fixture.init();
    defer f.deinit();
    const good = try manifest(f.arena.allocator());
    const parsed = try metadata.parse(good);
    try std.testing.expectEqualStrings(good, try metadata.render(f.arena.allocator(), parsed, true));
    const identities = try metadata.render(f.arena.allocator(), parsed, false);
    try std.testing.expect(std.mem.indexOf(u8, identities, "v1.0") == null);
    for ([_][]const u8{
        "",                                         "unknown " ++ commit, "pcre2 bad", "pcre2 " ++ commit ++ " one two",
        "pcre2 " ++ commit ++ "\npcre2 " ++ commit,
    }) |invalid| {
        if (metadata.parse(invalid)) |_| return error.AcceptedInvalidManifest else |_| {}
    }
    try f.write("locked", good);
    _ = try f.success(&.{ paths.deps_tool, "resolve", "deps.lock", "locked" });
    try std.testing.expectEqualStrings(good, try f.read("deps.lock"));
    try f.write("locked", "pcre2 invalid\n");
    try support.failed(try f.run(&.{ paths.deps_tool, "resolve", "deps.lock", "locked" }));
    try std.testing.expectEqualStrings(good, try f.read("deps.lock"));
}

test "dependency resolver: ignores previews and peels annotated stable tags" {
    const refs = commit ++ " refs/tags/v9.0-rc1\n" ++ commit ++ " refs/tags/v8.0-beta\n" ++ commit ++ " refs/tags/v7.0\n" ++ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/tags/v7.0^{}\n" ++ commit ++ " refs/tags/v6.0\n";
    const result = try metadata.select(metadata.dependency_specs[2], refs);
    try std.testing.expectEqualStrings("v7.0", result.version.?);
    try std.testing.expectEqualStrings("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", result.commit);
    try std.testing.expectError(error.NoStableTag, metadata.select(metadata.dependency_specs[0], refs));
}

test "dependency fetch: exact commits and recursive submodule paths survive dirty checkouts" {
    var f = try support.Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    for ([_][]const u8{ "GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME" }) |key| try f.env.put(key, "Fixture");
    for ([_][]const u8{ "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL" }) |key| try f.env.put(key, "fixture@example.invalid");
    try f.env.put("GIT_CONFIG_NOSYSTEM", "1");
    try f.env.put("GIT_CONFIG_GLOBAL", try f.path("gitconfig"));
    try f.env.put("GIT_ALLOW_PROTOCOL", "file");
    _ = try f.success(&.{ "git", "init", "--quiet", "remote" });
    _ = try f.success(&.{ "git", "init", "--quiet", "submodule" });
    try f.write("submodule/fixture", "submodule\n");
    _ = try f.success(&.{ "git", "-C", "submodule", "add", "." });
    _ = try f.success(&.{ "git", "-C", "submodule", "commit", "--quiet", "-m", "initial" });
    try f.write("remote/fixture", "original\n");
    _ = try f.success(&.{ "git", "-C", "remote", "submodule", "add", "--quiet", try f.path("submodule"), "nested module" });
    _ = try f.success(&.{ "git", "-C", "remote", "add", "." });
    _ = try f.success(&.{ "git", "-C", "remote", "commit", "--quiet", "-m", "initial" });
    const revision = std.mem.trim(u8, (try f.success(&.{ "git", "-C", "remote", "rev-parse", "HEAD" })).stdout, "\r\n");
    const url = try f.fileUrl("remote");
    for (metadata.dependency_specs) |spec| _ = try f.success(&.{ "git", "config", "--global", "--add", try a.print("url.{s}.insteadOf", .{url}), spec.repo_url });
    const locked = try metadata.render(a, @splat(.{ .commit = revision, .version = null }), false);
    try f.write("deps.lock", locked);
    const first_fetch = try f.success(&.{ paths.deps_tool, "fetch", "deps.lock" });
    try std.testing.expect(std.mem.indexOf(u8, first_fetch.stderr, "fatal:") == null);
    for (metadata.dependency_specs) |spec| {
        try std.testing.expectEqualStrings("original\n", try f.read(try a.print("deps/src/{s}/fixture", .{spec.name})));
        if (spec.needs_submodules) {
            try std.testing.expectEqualStrings("submodule\n", try f.read(try a.print("deps/src/{s}/nested module/fixture", .{spec.name})));
            try f.write(try a.print("deps/src/{s}/nested module/dirty", .{spec.name}), "dirty");
        }
        try f.write(try a.print("deps/src/{s}/fixture", .{spec.name}), "dirty");
        try f.write(try a.print("deps/src/{s}/untracked", .{spec.name}), "dirty");
    }
    try f.write("remote/fixture", "upstream changed\n");
    _ = try f.success(&.{ "git", "-C", "remote", "commit", "--quiet", "-am", "newer" });
    const cached_fetch = try f.success(&.{ paths.deps_tool, "fetch", "deps.lock" });
    try std.testing.expect(std.mem.indexOf(u8, cached_fetch.stderr, "fatal:") == null);
    for (metadata.dependency_specs) |spec| {
        try std.testing.expectEqualStrings("original\n", try f.read(try a.print("deps/src/{s}/fixture", .{spec.name})));
        try std.testing.expectError(error.FileNotFound, f.read(try a.print("deps/src/{s}/untracked", .{spec.name})));
        if (spec.needs_submodules) try std.testing.expectError(error.FileNotFound, f.read(try a.print("deps/src/{s}/nested module/dirty", .{spec.name})));
    }
    try f.write("deps.lock", try manifest(a));
    const missing_commit = try f.run(&.{ paths.deps_tool, "fetch", "deps.lock" });
    try support.failed(missing_commit);
    try support.contains(missing_commit.stderr, "fatal:");
    try support.contains(missing_commit.stderr, "Command failed");
}

test "dependency fingerprint: SHA-256 reflects flags, recipes, manifest, SDK and target but ignores display labels" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("build_support");
    const a = f.arena.allocator();
    const locked = try manifest(a);
    try f.write("deps.lock", locked);
    const args = &.{ paths.deps_tool, "fingerprint", "deps.lock", "linux-x86_64-gnu", "x86_64-linux-gnu", "none" };
    const original = (try f.success(args)).stdout;
    try std.testing.expectEqual(@as(usize, 65), original.len); // 64 hex chars + '\n'
    try f.write("deps.lock", try metadata.render(a, try metadata.parse(locked), false));
    try std.testing.expectEqualStrings(original, (try f.success(args)).stdout);
    for ([_][]const u8{ "CFLAGS", "CXXFLAGS", "ASMFLAGS", "ASM_NASMFLAGS", "LDFLAGS", "MACOSX_DEPLOYMENT_TARGET" }) |key| {
        const old = f.env.get(key);
        try f.env.put(key, "variant");
        try std.testing.expect(!std.mem.eql(u8, original, (try f.success(args)).stdout));
        if (old) |value| try f.env.put(key, value) else _ = f.env.swapRemove(key);
    }
    const musl = try f.success(&.{ paths.deps_tool, "fingerprint", "deps.lock", "linux-x86_64-musl", "x86_64-linux-musl", "none" });
    try std.testing.expectEqual(@as(usize, 65), musl.stdout.len);
    try std.testing.expect(!std.mem.eql(u8, original, musl.stdout));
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
        const old = try f.read(path);
        try f.write(path, try a.print("{s}\n", .{old}));
        try std.testing.expect(!std.mem.eql(u8, original, (try f.success(args)).stdout));
        try f.write(path, old);
    }
    try f.write("sdk/SDKSettings.json", "first");
    const sdk_args = &.{ paths.deps_tool, "fingerprint", "deps.lock", "macos-x86_64", "x86_64-macos", try f.path("sdk") };
    const before = (try f.success(sdk_args)).stdout;
    try f.write("sdk/SDKSettings.json", "second");
    try std.testing.expect(!std.mem.eql(u8, before, (try f.success(sdk_args)).stdout));

    // A rejected source checkout must not destroy the previous install.
    try f.write("deps/install/x86_64-linux-gnu/sentinel", "keep");
    const missing_source = try f.run(&.{ paths.deps_tool, "build", "deps.lock", "linux-x86_64-gnu", "x86_64-linux-gnu", "none", paths.zig_tool, paths.zig });
    try support.failed(missing_source);
    try support.contains(missing_source.stderr, "MissingDependencySources");
    try std.testing.expectEqualStrings("keep", try f.read("deps/install/x86_64-linux-gnu/sentinel"));
}

test "dependency recipe: staged atomic installs preserve prior artifacts on failure and honor jobs" {
    var f = try support.Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const builtin = @import("builtin");
    try f.copy("build_support");
    try f.tmp.dir().createDirPath(std.testing.io, "tools with spaces");
    const cmake_path = try f.path(comptime "tools with spaces/cmake" ++ builtin.target.exeFileExt());
    try std.Io.Dir.cwd().copyFile(paths.cmake_fixture, .cwd(), cmake_path, std.testing.io, .{});
    try f.env.put("PATH", try a.print("{s}{c}{s}", .{ try f.path("tools with spaces"), std.Io.Dir.path.delimiter, f.env.get("PATH") orelse "" }));
    for ([_][]const u8{ "GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME" }) |key| try f.env.put(key, "Fixture");
    for ([_][]const u8{ "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL" }) |key| try f.env.put(key, "fixture@example.invalid");
    try f.env.put("GIT_CONFIG_NOSYSTEM", "1");
    try f.env.put("GIT_CONFIG_GLOBAL", try f.path("gitconfig"));
    _ = try f.success(&.{ "git", "init", "--quiet", "source" });
    try f.write("source/include/openssl/ssl.h", "fixture");
    try f.write("source/include/openssl/crypto.h", "fixture");
    for ([_][]const u8{ "nghttp2", "ngtcp2", "nghttp3" }) |name| {
        try f.write(try a.print("source/lib/{s}_map.h", .{name}), try a.print("typedef struct {s}_map {{ void *old; }} {s}_map;\n", .{ name, name }));
        try f.write(try a.print("source/lib/{s}_pq.h", .{name}), "/* Implementation of priority queue */\nvoid *old_queue;\n#endif\n");
    }
    try f.write("source/lib/nghttp3_conn.c",
        \\static int conn_on_priority_update_stream(void) {
        \\  int rv;
        \\  if (stream == NULL) {
        \\    create_speculative_stream();
        \\  }
        \\  if (stream->flags & NGHTTP3_STREAM_FLAG_SERVER_PRIORITY_SET) return 0;
        \\  return update_stream();
        \\}
        \\int nghttp3_conn_on_priority_update(void) { return 0; }
        \\
    );
    try f.write("source/lib/nghttp3_stream.c",
        \\int nghttp3_stream_ensure_chunk(void) {
        \\  if (n == NGHTTP3_STREAM_MIN_CHUNK_SIZE) {
        \\    p = allocate_chunk();
        \\  } else {
        \\    p = allocate_large_chunk();
        \\  }
        \\  if (p == NULL) return NGHTTP3_ERR_NOMEM;
        \\  if (nghttp3_ringbuf_full(chunks)) {
        \\    rv = nghttp3_ringbuf_reserve(chunks, nlen);
        \\    if (rv != 0) return rv;
        \\  }
        \\  chunk = nghttp3_ringbuf_push_back(chunks);
        \\  return 0;
        \\}
        \\nghttp3_buf *nghttp3_stream_get_chunk(void) { return NULL; }
        \\
    );
    try f.write("source/crypto/internal.h",
        \\#if defined(OPENSSL_THREADS) && \
        \\    (!defined(OPENSSL_WINDOWS) || defined(__MINGW32__))
        \\#define OPENSSL_PTHREADS
        \\#endif
        \\
    );
    try f.write("source/crypto/thread_win.cc",
        \\#define STRINGIFY(x) #x
        \\#ifdef _WIN64
        \\#pragma const_seg(".CRT$XLC")
        \\#endif  // _WIN64
        \\
    );
    _ = try f.success(&.{ "git", "-C", "source", "add", "." });
    _ = try f.success(&.{ "git", "-C", "source", "commit", "--quiet", "-m", "fixture" });
    const revision = std.mem.trim(u8, (try f.success(&.{ "git", "-C", "source", "rev-parse", "HEAD" })).stdout, "\r\n");
    for (metadata.dependency_specs) |spec| _ = try f.success(&.{ "git", "clone", "--quiet", try f.path("source"), try a.print("deps/src/{s}", .{spec.name}) });
    try f.write("deps.lock", try metadata.render(a, @splat(.{ .commit = revision, .version = null }), false));
    try f.write("sdk with spaces/SDKSettings.json", "{}");
    const sdk_path = try f.path("sdk with spaces");
    const target = "windows-x86_64";
    const triple = "x86_64-windows-gnu";
    const launcher = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, paths.zig_tool, a);
    const args = &.{ paths.deps_tool, "build", "deps.lock", target, triple, sdk_path, launcher, paths.zig };
    const install = "deps/install/" ++ triple;
    try f.write(install ++ "/sentinel", "keep");
    try f.write("deps/src/pcre2/include/openssl/ssl.h", "locally modified source");
    const dirty = try f.run(args);
    try support.failed(dirty);
    try support.contains(dirty.stderr, "DirtyDependencySources");
    try std.testing.expectEqualStrings("keep", try f.read(install ++ "/sentinel"));
    _ = try f.success(&.{ "git", "-C", "deps/src/pcre2", "checkout", "--", "include/openssl/ssl.h" });

    for ([_][]const u8{ "0", "bad", "-1" }) |bad| {
        try f.env.put("WIZDNS_DEPS_JOBS", bad);
        try support.failed(try f.run(args));
        try std.testing.expectEqualStrings("keep", try f.read(install ++ "/sentinel"));
    }

    const flags = "-O2 -DUSER_FLAG=1";
    try f.env.put("CFLAGS", flags);
    for ([_]?[]const u8{ null, "", "3" }) |jobs| {
        if (jobs) |value| try f.env.put("WIZDNS_DEPS_JOBS", value) else _ = f.env.swapRemove("WIZDNS_DEPS_JOBS");
        try f.tmp.dir().deleteTree(std.testing.io, install);
        _ = try f.success(args);
        const log = try f.read("cmake-invocations.jsonl");
        var records = std.mem.tokenizeScalar(u8, log, '\n');
        var builds: usize = 0;
        var configs: usize = 0;
        while (records.next()) |line| {
            const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            const object = parsed.value.object;
            const argv = object.get("argv").?.array.items;
            try std.testing.expectEqualStrings(triple, object.get("target").?.string);
            try std.testing.expectEqualStrings(sdk_path, object.get("sysroot").?.string);
            try std.testing.expectEqualStrings(flags, object.get("cflags").?.string);
            if (builtin.os.tag == .windows) {
                try std.testing.expect(std.mem.indexOfScalar(u8, object.get("tools").?.string, '\\') == null);
                for (argv) |arg| {
                    if (std.mem.startsWith(u8, arg.string, "-DCMAKE_") or std.mem.startsWith(u8, arg.string, "-DBORINGSSL_"))
                        try std.testing.expect(std.mem.indexOfScalar(u8, arg.string, '\\') == null);
                }
            }
            if (std.mem.eql(u8, argv[0].string, "--build")) {
                try std.testing.expectEqualStrings("--parallel", argv[2].string);
                const expected_jobs = if (jobs) |value| (if (value.len == 0) "2" else value) else "2";
                try std.testing.expectEqualStrings(expected_jobs, argv[3].string);
                builds += 1;
            } else if (std.mem.eql(u8, argv[0].string, "-S")) {
                const uses_quic_storage = std.mem.endsWith(u8, argv[1].string, "/ngtcp2") or std.mem.endsWith(u8, argv[1].string, "/nghttp3");
                var without_pool = false;
                for (argv) |arg| if (std.mem.eql(u8, arg.string, "-DCMAKE_C_FLAGS_INIT=-DNOMEMPOOL")) {
                    without_pool = true;
                };
                try std.testing.expectEqual(uses_quic_storage, without_pool);
                if (uses_quic_storage or std.mem.endsWith(u8, argv[1].string, "/nghttp2")) {
                    const name = std.Io.Dir.path.basename(argv[1].string);
                    const header = try f.read(try a.print("{s}/lib/{s}_pq.h", .{ argv[1].string, name }));
                    try support.contains(header, "*parent, *left, *right;");
                    try support.contains(try f.read(try a.print("{s}/lib/{s}_pq.c", .{ argv[1].string, name })), "static void swap_parent");
                    try support.contains(try f.read(try a.print("deps/src/{s}/lib/{s}_pq.h", .{ name, name })), "old_queue");
                }
                if (std.mem.endsWith(u8, argv[1].string, "/boringssl")) {
                    const internal_h = try f.read(try a.print("{s}/crypto/internal.h", .{argv[1].string}));
                    try support.contains(internal_h, "#if defined(OPENSSL_THREADS) && !defined(OPENSSL_WINDOWS)");
                    try std.testing.expect(std.mem.indexOf(u8, internal_h, "defined(__MINGW32__)") == null);
                    try support.contains(try f.read("deps/src/boringssl/crypto/internal.h"), "defined(__MINGW32__)");
                    const thread_win = try f.read(try a.print("{s}/crypto/thread_win.cc", .{argv[1].string}));
                    try support.contains(thread_win, "__attribute__((section(\".CRT$XLC\"), used))");
                }
                if (std.mem.endsWith(u8, argv[1].string, "/nghttp2")) {
                    try support.contains(try f.read(try a.print("{s}/lib/nghttp2_map.h", .{argv[1].string})), "*root;");
                    try support.contains(try f.read(try a.print("{s}/lib/nghttp2_map.c", .{argv[1].string})), "static Node *balance");
                    try support.contains(try f.read("deps/src/nghttp2/lib/nghttp2_map.h"), "void *old;");
                }
                if (std.mem.endsWith(u8, argv[1].string, "/nghttp3")) {
                    const priority_source = try f.read(try a.print("{s}/lib/nghttp3_conn.c", .{argv[1].string}));
                    try support.contains(priority_source, "if (stream == NULL) return 0;");
                    try std.testing.expect(std.mem.indexOf(u8, priority_source, "create_speculative_stream") == null);
                    try support.contains(try f.read("deps/src/nghttp3/lib/nghttp3_conn.c"), "create_speculative_stream");
                    const stream = try f.read(try a.print("{s}/lib/nghttp3_stream.c", .{argv[1].string}));
                    const original_stream = try f.read("deps/src/nghttp3/lib/nghttp3_stream.c");
                    try std.testing.expect(std.mem.indexOf(u8, stream, "nghttp3_ringbuf_reserve").? < std.mem.indexOf(u8, stream, "allocate_chunk()").?);
                    try std.testing.expect(std.mem.indexOf(u8, original_stream, "allocate_chunk()").? < std.mem.indexOf(u8, original_stream, "nghttp3_ringbuf_reserve").?);
                }
                if (uses_quic_storage) {
                    const name = std.Io.Dir.path.basename(argv[1].string);
                    try support.contains(try f.read(try a.print("{s}/lib/{s}_map.h", .{ argv[1].string, name })), "_ksl tree;");
                    try support.contains(try f.read(try a.print("{s}/lib/{s}_map.c", .{ argv[1].string, name })), "KSL(ksl_insert)");
                    try support.contains(try f.read(try a.print("deps/src/{s}/lib/{s}_map.h", .{ name, name })), "void *old;");
                }
                configs += 1;
            }
        }
        try std.testing.expectEqual(@as(usize, 5), builds);
        try std.testing.expectEqual(@as(usize, 5), configs);
        try f.tmp.dir().deleteFile(std.testing.io, "cmake-invocations.jsonl");
    }

    try f.tmp.dir().deleteTree(std.testing.io, "deps/src");
    _ = try f.success(args);
    _ = try f.success(&.{ paths.deps_tool, "verify", "deps.lock", target, triple, sdk_path });
    try std.testing.expectError(error.FileNotFound, f.read("cmake-invocations.jsonl"));
    for ([_][]const u8{ "lib/libssl.a", "include/ngtcp2/ngtcp2_crypto_boringssl.h", "include/nghttp3/version.h" }) |file| {
        const path = try a.print("{s}/{s}", .{ install, file });
        try f.tmp.dir().deleteFile(std.testing.io, path);
        const result = try f.run(&.{ paths.deps_tool, "verify", "deps.lock", target, triple, sdk_path });
        try support.failed(result);
        try support.contains(result.stderr, "InvalidDependencyArtifacts");
        try f.write(path, "fixture");
    }
}

test "dependency toolchain: Windows paths and NOCRYPT flags survive CMake reload" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("build_support/toolchains");
    try f.env.put("ZIG_TOOL_DIR", "D:\\a\\wizdns\\tools with spaces");
    try f.env.put("ZIG_TOOL_SUFFIX", ".exe");
    try f.write("check.cmake",
        \\cmake_minimum_required(VERSION 3.16)
        \\include(build_support/toolchains/zig.cmake)
        \\if(NOT CMAKE_C_FLAGS_INIT MATCHES "-DNOCRYPT" OR NOT CMAKE_CXX_FLAGS_INIT MATCHES "-DNOCRYPT")
        \\  message(FATAL_ERROR "Missing -DNOCRYPT in Windows toolchain init flags")
        \\endif()
        \\if(NOT CMAKE_C_FLAGS_INIT MATCHES "-DNOMEMPOOL")
        \\  message(FATAL_ERROR "Lost caller C init flags")
        \\endif()
        \\foreach(tool CMAKE_C_COMPILER CMAKE_CXX_COMPILER CMAKE_ASM_COMPILER CMAKE_AR CMAKE_RANLIB)
        \\  set(expected "${${tool}}")
        \\  file(WRITE "${tool}.cmake" "set(reloaded \"${expected}\")\n")
        \\  include("${tool}.cmake")
        \\  if(NOT reloaded STREQUAL expected OR NOT reloaded MATCHES "^D:/a/wizdns/tools with spaces/")
        \\    message(FATAL_ERROR "Invalid generated ${tool}: ${reloaded}")
        \\  endif()
        \\endforeach()
    );
    for ([_][]const u8{ "x86_64-windows-gnu", "aarch64-windows-gnu" }) |triple| {
        try f.env.put("ZIG_TARGET", triple);
        _ = try f.success(&.{ "cmake", "-DCMAKE_C_FLAGS_INIT=-DNOMEMPOOL", "-P", "check.cmake" });
    }
}

test "dependency priority queues: stable entries retain heap positions without backing storage" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("build_support/protocol_priority_queue.c");
    try f.copy("tests/build/fixtures/protocol_priority_queue.c");
    const executable = try f.path(comptime "protocol-pq" ++ @import("builtin").target.exeFileExt());
    for ([_][]const u8{ "-DTEST_H2", "-UTEST_H2" }) |mode| {
        _ = try f.success(&.{ paths.zig, "cc", "-O2", "-UNDEBUG", "-Wall", "-Wextra", "-Werror", mode, "-I.", "tests/build/fixtures/protocol_priority_queue.c", "-o", executable });
        _ = try f.success(&.{executable});
    }
}

test "dependency tree maps: live nodes balance and deletion never allocates" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("build_support/protocol_tree_map.c");
    try f.copy("tests/build/fixtures/protocol_tree_map.c");
    const executable = try f.path(comptime "protocol-tree-map" ++ @import("builtin").target.exeFileExt());
    _ = try f.success(&.{ paths.zig, "cc", "-O2", "-UNDEBUG", "-Wall", "-Wextra", "-Werror", "-I.", "tests/build/fixtures/protocol_tree_map.c", "-o", executable });
    _ = try f.success(&.{executable});
}

test "dependency command: oversized stderr fails while stdout remains open" {
    var f = try support.Fixture.init();
    defer f.deinit();
    const ctx: @import("build_tools").host_io.Context = .{
        .allocator = f.arena.allocator(),
        .io = std.testing.io,
        .env = &f.env,
    };
    try std.testing.expectError(error.StreamTooLong, ctx.run(&.{ paths.cmake_fixture, "--oversized-stderr" }));
}

test "dependency copyTree: preserves symlinks inside source trees" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.write("src/sub/file.txt", "hello");
    const src_dir = try f.path("src");
    const dst_dir = try f.path("dst");
    try std.Io.Dir.cwd().symLink(std.testing.io, "sub/file.txt", try f.path("src/link.txt"), .{});
    try std.Io.Dir.cwd().symLink(std.testing.io, "missing.txt", try f.path("src/dangling.txt"), .{});

    const ctx: @import("build_tools").host_io.Context = .{
        .allocator = f.arena.allocator(),
        .io = std.testing.io,
        .env = &f.env,
    };
    try ctx.copyTree(src_dir, dst_dir);

    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len1 = try std.Io.Dir.cwd().readLink(std.testing.io, try f.path("dst/link.txt"), &buf);
    try std.testing.expectEqualStrings("sub/file.txt", buf[0..len1]);
    const len2 = try std.Io.Dir.cwd().readLink(std.testing.io, try f.path("dst/dangling.txt"), &buf);
    try std.testing.expectEqualStrings("missing.txt", buf[0..len2]);
    try std.testing.expectEqualStrings("hello", try f.read("dst/link.txt"));
}
