// Records dependency recipe argv and installs fixture artifacts without compiling third-party code.
const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    if (args.len == 2 and std.mem.eql(u8, args[1], "--oversized-stderr")) {
        const block = @as([64 * 1024]u8, @splat('x'));
        for (0..320) |_| try std.Io.File.stderr().writeStreamingAll(io, &block);
        return;
    }
    const cwd = std.Io.Dir.cwd();
    const log = try cwd.createFile(io, "cmake-invocations.jsonl", .{ .truncate = false });
    defer log.close(io);
    const end = try log.length(io);
    const record = try std.json.Stringify.valueAlloc(a, .{
        .argv = args[1..],
        .cflags = init.environ_map.get("CFLAGS"),
        .cxxflags = init.environ_map.get("CXXFLAGS"),
        .asmflags = init.environ_map.get("ASMFLAGS"),
        .nasmflags = init.environ_map.get("ASM_NASMFLAGS"),
        .ldflags = init.environ_map.get("LDFLAGS"),
        .target = init.environ_map.get("ZIG_TARGET"),
        .sysroot = init.environ_map.get("ZIG_SYSROOT"),
        .tools = init.environ_map.get("ZIG_TOOL_DIR"),
    }, .{});
    try log.writePositionalAll(io, try a.print("{s}\n", .{record}), end);
    if (args.len < 3) return error.InvalidArguments;
    if (std.mem.eql(u8, args[1], "--build")) {
        if (std.mem.eql(u8, std.Io.Dir.path.basename(args[2]), "boringssl")) {
            for ([_][]const u8{ "libssl.a", "libcrypto.a" }) |name| try write(io, try a.print("{s}/{s}", .{ args[2], name }), "fixture");
        }
    } else if (std.mem.eql(u8, args[1], "--install")) {
        const prefix = try cwd.readFileAlloc(io, try a.print("{s}/install-prefix", .{args[2]}), a, .limited(16384));
        const name = std.Io.Dir.path.basename(args[2]);
        const files: []const []const u8 = if (std.mem.eql(u8, name, "pcre2"))
            &.{ "lib/libpcre2-8.a", "include/pcre2.h" }
        else if (std.mem.eql(u8, name, "nghttp2"))
            &.{ "lib/libnghttp2.a", "include/nghttp2/nghttp2.h", "include/nghttp2/nghttp2ver.h" }
        else if (std.mem.eql(u8, name, "nghttp3"))
            &.{ "lib/libnghttp3.a", "include/nghttp3/nghttp3.h", "include/nghttp3/version.h" }
        else if (std.mem.eql(u8, name, "ngtcp2"))
            &.{
                "lib/libngtcp2.a",
                "lib/libngtcp2_crypto_boringssl.a",
                "include/ngtcp2/ngtcp2.h",
                "include/ngtcp2/ngtcp2_crypto.h",
                "include/ngtcp2/ngtcp2_crypto_boringssl.h",
                "include/ngtcp2/version.h",
            }
        else
            return error.UnknownDependency;
        for (files) |file| try write(io, try a.print("{s}/{s}", .{ prefix, file }), "fixture");
    } else {
        var output: ?[]const u8 = null;
        var prefix: ?[]const u8 = null;
        for (args[1..], 1..) |arg, i| {
            if (std.mem.eql(u8, arg, "-B")) output = args[i + 1];
            if (std.mem.startsWith(u8, arg, "-DCMAKE_INSTALL_PREFIX=")) prefix = arg[23..];
        }
        try write(io, try a.print("{s}/install-prefix", .{output orelse return error.MissingBuildDirectory}), prefix orelse return error.MissingInstallPrefix);
    }
}

fn write(io: std.Io, path: []const u8, bytes: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    if (std.Io.Dir.path.dirname(path)) |parent| try cwd.createDirPath(io, parent);
    try cwd.writeFile(io, .{ .sub_path = path, .data = bytes });
}
