// Runs one selected test case in a supervised child and distinguishes fatal exit from fixture failure.
const std = @import("std");
const builtin = @import("builtin");
const subprocess = @import("../platform/subprocess.zig");
const marker_name = "WIZDNS_DEATH_TEST_CASE";

fn expire(id: std.process.Child.Id, expired: *std.atomic.Value(bool), timeout_ms: u32) void {
    std.Io.sleep(std.testing.io, .fromMilliseconds(timeout_ms), .awake) catch return;
    expired.store(true, .release);
    subprocess.forceStop(id);
}

pub fn expectFailure(test_name: []const u8, case_name: []const u8, timeout_ms: u32, context: anytype, comptime execute: anytype) !void {
    std.debug.assert(timeout_ms > 0);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const marker = try allocator.print("{s}:{s}", .{ test_name, case_name });
    const selected = std.process.Environ.getAlloc(std.testing.environ, allocator, marker_name) catch |err| switch (err) {
        error.EnvironmentVariableMissing => null,
        else => return err,
    };
    if (selected) |value| {
        if (!std.mem.eql(u8, value, marker)) return;
        execute(context) catch |err| {
            std.debug.print("death case {s} failed before fatal termination: {t}\n", .{ marker, err });
            if (@errorReturnTrace()) |trace| std.debug.dumpErrorReturnTrace(trace);
            std.process.exit(98);
        };
        std.debug.print("death case {s} returned without fatal termination\n", .{marker});
        std.process.exit(97);
    }
    var index: ?usize = null;
    for (builtin.test_functions, 0..) |test_fn, i| {
        if (!std.mem.endsWith(u8, test_fn.name, test_name)) continue;
        if (index != null) return error.AmbiguousDeathTest;
        index = i;
    }
    const test_index = index orelse return error.MissingDeathTest;
    const executable = try std.process.executablePathAlloc(std.testing.io, allocator);
    var environment = try std.testing.environ.createMap(allocator);
    try environment.put(marker_name, marker);
    const run_arg = try allocator.print("--run-index={d}", .{test_index});
    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{ executable, run_arg },
        .environ_map = &environment,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .inherit,
    });
    defer child.kill(std.testing.io);
    const retained = try subprocess.retain(child.id.?);
    defer subprocess.release(retained);
    var expired: std.atomic.Value(bool) = .init(false);
    const term = blk: {
        var watchdog = try std.Io.concurrent(std.testing.io, expire, .{ retained, &expired, timeout_ms });
        defer watchdog.cancel(std.testing.io);
        break :blk try child.wait(std.testing.io);
    };
    if (expired.load(.acquire)) return error.DeathTestTimeout;
    if (term != .exited or term.exited != 1) return error.UnexpectedDeathTestExit;
}
