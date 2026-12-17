// Holds an exclusive lock while alive so parent tests observe immediate process-scope termination.
const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const cwd = std.Io.Dir.cwd();
    const lock = try cwd.createFile(init.io, "peer.lock", .{ .read = true, .truncate = false });
    defer lock.close(init.io);
    try lock.lock(init.io, .exclusive);
    try cwd.writeFile(init.io, .{ .sub_path = "peer-ready", .data = "ready" });
    try std.Io.sleep(init.io, .fromSeconds(4), .awake);
    try cwd.writeFile(init.io, .{ .sub_path = "peer-completed", .data = "survived" });
}
