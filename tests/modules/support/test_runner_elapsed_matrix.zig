// Checks readable test durations at unit boundaries without waiting for elapsed time.
const std = @import("std");
const Elapsed = @import("../../support/core/runner.zig").Elapsed;

test "test runner: elapsed time preserves milliseconds across unit boundaries" {
    const cases = .{
        .{ 0, "0ms" },
        .{ 19, "19ms" },
        .{ 999, "999ms" },
        .{ 1_000, "1s 0ms" },
        .{ 26_103, "26s 103ms" },
        .{ 59_999, "59s 999ms" },
        .{ 60_000, "1m 0s 0ms" },
        .{ 62_003, "1m 2s 3ms" },
        .{ 3_599_999, "59m 59s 999ms" },
        .{ 3_600_000, "1h 0m 0s 0ms" },
        .{ 3_723_004, "1h 2m 3s 4ms" },
        .{ 90_000_000, "25h 0m 0s 0ms" },
        .{ std.math.maxInt(u64), "5124095576030h 25m 51s 615ms" },
    };
    inline for (cases) |case| {
        var buf: [64]u8 = undefined;
        try std.testing.expectEqualStrings(case[1], try std.fmt.bufPrint(&buf, "{f}", .{Elapsed{ .ms = case[0] }}));
    }
}
