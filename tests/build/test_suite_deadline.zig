// Verifies local test processes enforce deadlines and immediately reclaim owned descendant scopes.
const std = @import("std");
const paths = @import("build_test_paths");
const support = @import("support/fixture.zig");

fn expectPeerReclaimed(f: *support.Fixture) !void {
    const lock = try f.tmp.dir().createFile(std.testing.io, "peer.lock", .{ .read = true, .truncate = false });
    defer lock.close(std.testing.io);
    // OS releases the peer's exclusive lock immediately once the process dies; bounded retry absorbs scheduler lag.
    var acquired = false;
    for (0..200) |_| {
        if (try lock.tryLock(std.testing.io, .exclusive)) {
            lock.unlock(std.testing.io);
            acquired = true;
            break;
        }
        try std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake);
    }
    try std.testing.expect(acquired);
    try std.testing.expectError(error.FileNotFound, f.read("peer-completed"));
}

test "test deadline: completes normally and rejects a stalled test" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("tests/support/core/runner.zig");
    try f.copy("tests/support/platform/process_scope.zig");
    try f.write("build.zig",
        \\// Exercises the shared test deadline without product dependencies.
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    const module = b.createModule(.{ .root_source_file = b.path("sample.zig"), .target = b.graph.host, .optimize = .debug });
        \\    const options = b.addOptions();
        \\    options.addOption([]const u8, "suite_name", "deadline-fixture");
        \\    options.addOption(u32, "timeout_seconds", 1);
        \\    options.addOption(bool, "init_winsock", false);
        \\    module.addOptions("test_limits", options);
        \\    module.addAnonymousImport("process_scope", .{ .root_source_file = b.path("tests/support/platform/process_scope.zig"), .link_libc = true });
        \\    const tests = b.addTest(.{ .root_module = module, .test_runner = .{ .path = b.path("tests/support/core/runner.zig"), .mode = .simple } });
        \\    const run = b.addRunArtifact(tests);
        \\    run.addPassthruArgs();
        \\    run.stdio = .inherit;
        \\    run.has_side_effects = true;
        \\    b.step("test", "Run fixture").dependOn(&run.step);
        \\}
    );
    try f.write("sample.zig", "// Successful test fixture.\ntest \"normal completion\" {}\n");
    _ = try f.success(&.{ paths.zig, "build", "test" });
    const empty = try f.run(&.{ paths.zig, "build", "test", "--", "--filter=missing" });
    try support.failed(empty);
    try support.contains(empty.stderr, "0 tests matched");
    _ = try f.success(&.{ paths.zig, "build", "test", "--", "--filter=missing", "--prior-match=1", "--prior-match=0" });

    try f.write("sample.zig",
        \\// Deliberately outlives the fixture deadline.
        \\const std = @import("std");
        \\test "stalled fixture" {
        \\    try std.Io.sleep(std.testing.io, .fromSeconds(10), .awake);
        \\}
    );
    const result = try f.run(&.{ paths.zig, "build", "test" });
    try support.failed(result);
    try support.contains(result.stderr, "test suite exceeded 1s deadline");
    try support.contains(result.stderr, "stalled fixture");
}

test "test process scope: normal reexec skip errors and deadline close live descendants" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("tests/support/core/runner.zig");
    try f.copy("tests/support/platform/process_scope.zig");
    try f.write("peer.zig", @embedFile("fixtures/deadline_peer.zig"));
    try f.write("sample.zig", @embedFile("fixtures/deadline_family_test.zig"));
    try f.write("build.zig",
        \\// Keeps child-cleanup regression independent of product dependencies.
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    const peer = b.addExecutable(.{ .name = "deadline-peer", .root_module = b.createModule(.{ .root_source_file = b.path("peer.zig"), .target = b.graph.host, .optimize = .debug }) });
        \\    const module = b.createModule(.{ .root_source_file = b.path("sample.zig"), .target = b.graph.host, .optimize = .debug });
        \\    const options = b.addOptions();
        \\    options.addOptionPath("peer", peer.getEmittedBin());
        \\    module.addOptions("options", options);
        \\    const limits = b.addOptions();
        \\    limits.addOption([]const u8, "suite_name", "scope-fixture");
        \\    limits.addOption(u32, "timeout_seconds", 3);
        \\    limits.addOption(bool, "init_winsock", false);
        \\    module.addOptions("test_limits", limits);
        \\    module.addAnonymousImport("process_scope", .{ .root_source_file = b.path("tests/support/platform/process_scope.zig"), .link_libc = true });
        \\    const tests = b.addTest(.{ .root_module = module, .test_runner = .{ .path = b.path("tests/support/core/runner.zig"), .mode = .simple } });
        \\    b.getInstallStep().dependOn(&b.addInstallFile(tests.getEmittedBin(), b.fmt("scope{s}", .{b.graph.host.result.exeFileExt()})).step);
        \\}
    );
    _ = try f.success(&.{ paths.zig, "build" });
    const executable = try f.path(comptime "zig-out/scope" ++ @import("builtin").target.exeFileExt());
    for ([_][]const u8{ "normal", "same_exe", "skip", "error", "leak", "panic", "log_error", "capture_error", "deadline" }) |mode| {
        try f.env.put("WIZDNS_SCOPE_FIXTURE_MODE", mode);
        const result = try f.run(&.{executable});
        if (std.mem.eql(u8, mode, "normal") or std.mem.eql(u8, mode, "same_exe") or std.mem.eql(u8, mode, "skip")) {
            try std.testing.expect(result.term.success());
            try support.contains(result.stderr, "=== scope-fixture:");
            try std.testing.expect(std.mem.indexOf(u8, result.stderr, "scoped child noise") == null);
            try std.testing.expect(std.mem.indexOf(u8, result.stderr, "scoped direct stderr noise") == null);
        } else {
            try support.failed(result);
            const diagnostic = if (std.mem.eql(u8, mode, "error")) "returning ScopedChildFailure\n" else if (std.mem.eql(u8, mode, "panic")) "scoped child panic" else if (std.mem.eql(u8, mode, "leak")) "leaked" else if (std.mem.eql(u8, mode, "log_error")) "ScopedChildLogError" else if (std.mem.eql(u8, mode, "capture_error")) "stderr capture reset failed" else "test suite exceeded 3s deadline";
            try support.contains(result.stderr, diagnostic);
            if (std.mem.eql(u8, mode, "log_error")) try support.contains(result.stderr, "2 logged errors");
            try support.contains(result.stderr, "scoped child noise");
            try support.contains(result.stderr, "scoped direct stderr noise");
        }
        try std.testing.expectEqualStrings("ready", try f.read("peer-ready"));
        try expectPeerReclaimed(&f);
        try f.tmp.dir().deleteFile(std.testing.io, "peer-ready");
    }
}

test "test owner lifetime: outer deadline and owner termination reclaim independent nested runners" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("tests/support/core/runner.zig");
    try f.copy("tests/support/platform/process_scope.zig");
    try f.write("build.zig", @embedFile("fixtures/deadline_nested_build.zig"));
    try f.write("peer.zig", @embedFile("fixtures/deadline_peer.zig"));
    try f.write("inner.zig", @embedFile("fixtures/deadline_nested_inner.zig"));
    try f.write("outer.zig", @embedFile("fixtures/deadline_nested_outer.zig"));
    for ([_]bool{ true, false }) |deadline| {
        _ = try f.success(&.{ paths.zig, "build", if (deadline) "-Ddeadline=true" else "-Ddeadline=false" });
        const executable = try f.path(comptime "zig-out/outer" ++ @import("builtin").target.exeFileExt());
        const stderr = try f.tmp.dir().createFile(std.testing.io, "outer.log", .{});
        defer stderr.close(std.testing.io);
        var outer = try std.process.spawn(std.testing.io, .{ .argv = &.{executable}, .cwd = .{ .path = f.root }, .environ_map = &f.env, .stdin = .ignore, .stdout = .ignore, .stderr = .{ .file = stderr } });
        defer outer.kill(std.testing.io);
        var ready = false;
        for (0..500) |_| {
            _ = f.tmp.dir().statFile(std.testing.io, "nested-ready", .{}) catch |err| switch (err) {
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
        if (deadline) {
            const term = try outer.wait(std.testing.io);
            try std.testing.expect(!term.success());
            try support.contains(try f.read("outer.log"), "test suite exceeded 2s deadline");
        } else {
            outer.kill(std.testing.io);
        }
        try std.testing.expectEqualStrings("ready", try f.read("peer-ready"));
        try expectPeerReclaimed(&f);
        try f.tmp.dir().deleteFile(std.testing.io, "peer-ready");
        try f.tmp.dir().deleteFile(std.testing.io, "nested-ready");
    }
}
