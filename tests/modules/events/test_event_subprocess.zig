// Verifies Windows argument boundaries through the shared subprocess quoting implementation.
const std = @import("std");
const subprocess = @import("../../support/platform/subprocess.zig");
test "subprocess: Windows arguments retain empty values quotes and trailing backslashes" {
    const cases = .{
        .{ "", "\"\"" },
        .{ "a b", "\"a b\"" },
        .{ "a\"b", "\"a\\\"b\"" },
        .{ "C:\\path\\", "\"C:\\path\\\\\"" },
    };
    inline for (cases) |case| {
        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try subprocess.quoteWindowsArgument(&out.writer, case[0]);
        try std.testing.expectEqualStrings(case[1], out.written());
    }
}
