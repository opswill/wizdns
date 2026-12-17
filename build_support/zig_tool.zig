// Invokes Zig as a native CMake compiler, archiver or ranlib executable.
const std = @import("std");
pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    const name = std.Io.Dir.path.stem(args[0]);
    const tool = if (std.mem.eql(u8, name, "zigcc")) "cc" else if (std.mem.eql(u8, name, "zigcxx")) "c++" else if (std.mem.eql(u8, name, "zigar")) "ar" else if (std.mem.eql(u8, name, "zigranlib")) "ranlib" else return error.UnknownTool;
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(a, &.{ init.environ_map.get("ZIG") orelse return error.MissingZig, tool });
    if (std.mem.eql(u8, tool, "cc") or std.mem.eql(u8, tool, "c++")) {
        try argv.appendSlice(a, &.{ "-target", init.environ_map.get("ZIG_TARGET") orelse return error.MissingTarget });
        if (init.environ_map.get("ZIG_SYSROOT")) |sysroot| {
            if (sysroot.len != 0) try argv.appendSlice(a, &.{ "--sysroot", sysroot });
        }
    }
    try argv.appendSlice(a, args[1..]);
    var child = try std.process.spawn(init.io, .{ .argv = argv.items });
    const term = try child.wait(init.io);
    std.process.exit(if (term == .exited) @intCast(@min(term.exited, 255)) else 1);
}
