// Starts an independent inner runner and exposes its peer readiness to the external owner.
const std = @import("std");
const options = @import("options");
test "nested outer with an independent runner" {
    _ = try std.process.spawn(std.testing.io, .{ .argv = &.{options.inner}, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    for (0..500) |_| {
        _ = std.Io.Dir.cwd().statFile(std.testing.io, "peer-ready", .{}) catch |err| switch (err) {
            error.FileNotFound => {
                try std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake);
                continue;
            },
            else => return err,
        };
        try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = "nested-ready", .data = "ready" });
        try std.Io.sleep(std.testing.io, .fromSeconds(5), .awake);
        return;
    }
    return error.NestedPeerNotReady;
}
