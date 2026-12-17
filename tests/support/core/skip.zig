// Records a structured skip reason with the active test runner and skips the current test.
const std = @import("std");
const root = @import("root");

pub fn withReason(reason: []const u8) error{SkipZigTest} {
    if (@hasDecl(root, "setSkipReason")) {
        root.setSkipReason(reason);
    } else {
        std.debug.print("skip: {s}\n", .{reason});
    }
    return error.SkipZigTest;
}
