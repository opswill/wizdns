// Leaves a ready child to exercise scope disposal after every runner termination mode.
const std = @import("std");
const options = @import("options");
fn logError() void {
    std.log.err("ScopedChildLogError", .{});
}

test "runner with a live child" {
    try std.testing.expect(!try std.testing.environ.contains(std.testing.allocator, "WIZDNS_TEST_RUNNER_CHILD"));
    try std.testing.expect(!try std.testing.environ.contains(std.testing.allocator, "WIZDNS_TEST_RUNNER_OWNER_FD"));
    const reexec = std.process.Environ.getAlloc(std.testing.environ, std.testing.allocator, "WIZDNS_SCOPE_FIXTURE_REEXEC") catch |err| switch (err) {
        error.EnvironmentVariableMissing => null,
        else => return err,
    };
    defer if (reexec) |value| std.testing.allocator.free(value);
    if (reexec != null) return;
    // Captured noise must vanish for passing/skipped tests and appear for failures.
    std.debug.print("scoped child noise\n", .{});
    try std.Io.File.stderr().writeStreamingAll(std.testing.io, "scoped direct stderr noise\n");
    const mode = try std.testing.environ.getAlloc(std.testing.allocator, "WIZDNS_SCOPE_FIXTURE_MODE");
    defer std.testing.allocator.free(mode);
    _ = try std.process.spawn(std.testing.io, .{ .argv = &.{options.peer}, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    var ready = false;
    for (0..100) |_| {
        _ = std.Io.Dir.cwd().statFile(std.testing.io, "peer-ready", .{}) catch |err| switch (err) {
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
    if (std.mem.eql(u8, mode, "capture_error")) {
        const scope = @import("process_scope");
        const file = try std.Io.Dir.cwd().openFile(std.testing.io, "peer-ready", .{});
        const handle = blk: {
            errdefer file.close(std.testing.io);
            break :blk try (scope.CaptureFile{ .file = file, .path = null }).handleText(std.testing.allocator);
        };
        defer std.testing.allocator.free(handle);
        var capture = try scope.StderrCapture.adopt(std.testing.io, handle);
        defer capture.deinit(std.testing.io);
        // A read-only capture must fail before redirection can hide diagnostics.
        capture.begin(std.testing.io);
    }
    if (std.mem.eql(u8, mode, "same_exe")) {
        var environment = try std.testing.environ.createMap(std.testing.allocator);
        defer environment.deinit();
        try environment.put("WIZDNS_SCOPE_FIXTURE_REEXEC", "1");
        const executable = try std.process.executablePathAlloc(std.testing.io, std.testing.allocator);
        defer std.testing.allocator.free(executable);
        var child = try std.process.spawn(std.testing.io, .{ .argv = &.{executable}, .environ_map = &environment, .stdin = .ignore, .stdout = .ignore, .stderr = .inherit });
        defer child.kill(std.testing.io);
        try std.testing.expect((try child.wait(std.testing.io)).success());
    }
    if (std.mem.eql(u8, mode, "skip")) return error.SkipZigTest;
    if (std.mem.eql(u8, mode, "leak")) _ = try std.testing.allocator.alloc(u8, 1);
    if (std.mem.eql(u8, mode, "log_error")) {
        const worker = try std.Thread.spawn(.{}, logError, .{});
        logError();
        worker.join();
    }
    if (std.mem.eql(u8, mode, "panic")) @panic("scoped child panic");
    if (std.mem.eql(u8, mode, "error")) {
        // The server runner reports failure status; error names in source excerpts are not portable.
        std.debug.print("returning ScopedChildFailure\n", .{});
        return error.ScopedChildFailure;
    }
    if (std.mem.eql(u8, mode, "deadline")) try std.Io.sleep(std.testing.io, .fromSeconds(30), .awake);
}
