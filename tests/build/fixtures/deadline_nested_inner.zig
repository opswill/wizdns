// Keeps a finite peer alive in an independently supervised inner test group.
const std = @import("std");
const options = @import("options");
test "nested inner with a live peer" {
    _ = try std.process.spawn(std.testing.io, .{ .argv = &.{options.peer}, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    try std.Io.sleep(std.testing.io, .fromSeconds(5), .awake);
}
