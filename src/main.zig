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

    // 解析命令行参数（跨平台需要 initAllocator；返回的是 NUL 结尾切片）
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();

    // 跳过程序名
    _ = args.skip();

    var config_path: []const u8 = "config.json"; // 默认配置文件

    // 解析 --config 或 -c 参数
    while (args.next()) |arg_z| {
        const arg = std.mem.sliceTo(arg_z, 0);
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            printHelp();
            return;
        }
        if (std.mem.eql(u8, arg, "--version")) {
            printVersion();
            return;
        }
        if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "-c")) {
            if (args.next()) |path_z| {
                config_path = std.mem.sliceTo(path_z, 0);
            } else {
                platform.compat.console.print("--config/-c 需要指定配置文件路径\n", .{});
                return error.MissingConfigPath;
            }
            continue;
        }

        // 未知参数不再静默忽略，避免用户拼写错误时误用默认配置。
        platform.compat.console.print("未知参数: {s}\n", .{arg});
        platform.compat.console.print("使用 --help 查看可用参数\n", .{});
        return error.UnknownArgument;
    }

    try server.start(init.io, allocator, config_path);
}
