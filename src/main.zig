// CLI argument parsing and DNS proxy entrypoint.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const server = @import("app/server.zig");
const platform = @import("platform/mod.zig");

fn printHelp() void {
    const msg =
        \\wizDNS - DNS 代理服务器
        \\
        \\用法:
        \\  wizdns [--config <path>]
        \\
        \\选项:
        \\  -c, --config <path>   指定配置文件路径（默认: config.json）
        \\  -h, --help            显示帮助并退出
        \\  --version             显示版本信息并退出
        \\
    ;

    platform.compat.console.printStdout("{s}", .{msg});
}

fn printVersion() void {
    const v = builtin.zig_version;
    platform.compat.console.printStdout(
        "wizdns {s} (built with zig {d}.{d}.{d})\n",
        .{ build_options.version, v.major, v.minor, v.patch },
    );
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        platform.compat.console.print("error: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

// Unwind owned resources before reporting an ordinary startup or CLI failure.
fn run(init: std.process.Init) !void {
    const allocator = init.gpa;

    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();

    _ = args.skip();

    var config_path: []const u8 = "config.json";

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            printHelp();
            return;
        }
        if (std.mem.eql(u8, arg, "--version")) {
            printVersion();
            return;
        }
        if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "-c")) {
            config_path = args.next() orelse {
                platform.compat.console.print("--config/-c 需要指定配置文件路径\n", .{});
                return error.MissingConfigPath;
            };
            continue;
        }

        platform.compat.console.print("未知参数: {s}\n", .{arg});
        platform.compat.console.print("使用 --help 查看可用参数\n", .{});
        return error.UnknownArgument;
    }

    try server.start(init.io, allocator, config_path);
}
