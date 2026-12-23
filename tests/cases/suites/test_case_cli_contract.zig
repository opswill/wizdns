// Verifies CLI diagnostics, default config lookup and log side effects with the actual binary.
const std = @import("std");
const process = @import("../../support/core/process_runner.zig");
const subprocess = @import("../../support/platform/subprocess.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");

fn contains(text: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, text, needle) == null) {
        std.debug.print("Missing {s}:\n{s}\n", .{ needle, text });
        return error.TestExpectedEqual;
    }
}

const Capture = struct {
    stdout: []const u8,
    stderr: []const u8,
};

fn capture(a: std.mem.Allocator, dir: std.Io.Dir, args: []const []const u8, code: u8) !Capture {
    const binary = try process.resolveBinaryPath(a);
    const argv = try std.mem.concat(a, []const u8, &.{ &.{binary}, args });
    var nonce: [12]u8 = undefined;
    std.testing.io.random(&nonce);
    const prefix = try a.print("cli-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    const stdout_name = try a.print("{s}.stdout.log", .{prefix});
    const stderr_name = try a.print("{s}.stderr.log", .{prefix});
    const stdout = try dir.createFile(std.testing.io, stdout_name, .{});
    defer stdout.close(std.testing.io);
    const stderr = try dir.createFile(std.testing.io, stderr_name, .{});
    defer stderr.close(std.testing.io);
    var child = try std.process.spawn(std.testing.io, .{ .argv = argv, .cwd = .{ .dir = dir }, .stdout = .{ .file = stdout }, .stderr = .{ .file = stderr } });
    defer child.kill(std.testing.io);
    const term = try process.waitForExit(&child, 10000);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = code }, term);
    return .{
        .stdout = try dir.readFileAlloc(std.testing.io, stdout_name, a, .limited(16 * 1024 * 1024)),
        .stderr = try dir.readFileAlloc(std.testing.io, stderr_name, a, .limited(16 * 1024 * 1024)),
    };
}

test "CLI: help version and failures expose one concise diagnostic" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const help = try capture(a, tmp.dir(), &.{"--help"}, 0);
    try std.testing.expectEqualStrings("", help.stderr);
    for ([_][]const u8{ "wizDNS - DNS 代理服务器", "用法:", "--version" }) |message| try contains(help.stdout, message);
    const version = try capture(a, tmp.dir(), &.{"--version"}, 0);
    try std.testing.expectEqualStrings("", version.stderr);
    try contains(version.stdout, "wizdns " ++ @import("test_paths").version);
    try contains(version.stdout, "built with zig");
    const failures = [_]struct { args: []const []const u8, messages: []const []const u8 }{
        .{ .args = &.{"--bad-arg"}, .messages = &.{ "未知参数: --bad-arg", "使用 --help 查看可用参数", "UnknownArgument" } },
        .{ .args = &.{"-c"}, .messages = &.{ "--config/-c 需要指定配置文件路径", "MissingConfigPath" } },
        .{ .args = &.{ "-c", "does-not-exist.json" }, .messages = &.{ "does-not-exist.json", "error: FileNotFound" } },
    };
    for (failures) |failure| {
        const result = try capture(a, tmp.dir(), failure.args, 1);
        try std.testing.expectEqualStrings("", result.stdout);
        for (failure.messages) |message| try contains(result.stderr, message);
        var lines = std.mem.splitScalar(u8, result.stderr, '\n');
        var errors: usize = 0;
        while (lines.next()) |line| if (std.mem.startsWith(u8, line, "error: ")) {
            errors += 1;
        };
        try std.testing.expectEqual(@as(usize, 1), errors);
        try std.testing.expect(std.mem.indexOf(u8, result.stderr, ".zig:") == null);
    }
}

test "CLI: malformed configuration and validation fail before opening the log" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const cases = [_]struct { data: []const u8, messages: []const []const u8 }{
        .{ .data = "{\n", .messages = &.{ "JSON 解析失败", "错误位置:", "UnexpectedEndOfInput" } },
        .{ .data = "{\"password\":\"private-marker\",}", .messages = &.{ "错误位置:", "SyntaxError" } },
        .{
            .data =
            \\{"listeners":[{"name":"l","protocol":"udp","address":"127.0.0.1","port":0}],
            \\"upstreams":[{"server":{"name":"u","protocol":"udp","address":"127.0.0.1","port":53}}],
            \\"resources":[{"name":"list","type":"remote","format":"domain_list","source":{"url":"ftp://example.com/?token=private-marker"}}]}
            ,
            .messages = &.{ "resources[0].source.url", "InvalidResourceUrl" },
        },
        .{ .data = "[]\n", .messages = &.{ "配置文件根节点必须是 JSON 对象", "error: InvalidConfigRoot" } },
        .{ .data = @embedFile("../data/cli_validation/rotate.json"), .messages = &.{ "global.log.rotate.max_size", "max_size 必须大于 0（单位 MB）" } },
        .{ .data = @embedFile("../data/cli_validation/metrics_address.json"), .messages = &.{ "global.metrics.address", "metrics 监听地址格式非法（仅支持 IP/IPv6）" } },
        .{ .data = @embedFile("../data/cli_validation/metrics_conflict.json"), .messages = &.{ "global.metrics", "metrics 端口与 TCP 类 listener 冲突" } },
        .{ .data = @embedFile("../data/cli_validation/doh_conflict.json"), .messages = &.{ "ListenerBindConflict", "tls.alpn_protocols = [\"h2\", \"http/1.1\"]" } },
        .{ .data = @embedFile("../data/cli_validation/bootstrap.json"), .messages = &.{ "upstreams", "必须至少配置一个不使用 proxy 的 upstream.server，作为 bootstrap 上游" } },
    };
    for (cases) |case| {
        try tmpdir.writeFile(tmp.dir(), "config.json", case.data);
        const result = try capture(a, tmp.dir(), &.{ "-c", "config.json" }, 1);
        try std.testing.expectEqualStrings("", result.stdout);
        try std.testing.expect(std.mem.indexOf(u8, result.stderr, "private-marker") == null);
        for (case.messages) |message| try contains(result.stderr, message);
        try std.testing.expectError(error.FileNotFound, tmp.dir().access(std.testing.io, "dns.log", .{}));
    }
}

test "CLI: default cwd config and explicit config record startup and graceful shutdown" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const binary = try process.resolveBinaryPath(a);
    for ([_]bool{ false, true }) |file_log| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info"{s}}}}},
            \\"listeners":[{{"name":"监听器启动失败 [app.server] [INFO ] 服务已启动","protocol":"udp","address":"127.0.0.1","port":{d}}}],
            \\"upstreams":[{{"server":{{"name":"bootstrap","protocol":"udp","address":"127.0.0.1","port":53}}}}],"rules":[]}}
        , .{ if (file_log) ",\"output\":\"dns.log\"" else "", @as(u16, 0) });
        try tmpdir.writeFile(tmp.dir(), "config.json", cfg);
        if (file_log) try tmpdir.writeFile(tmp.dir(), "dns.log", &(@as([65536]u8, @splat('\n'))));
        const output = try tmp.dir().createFile(std.testing.io, "output.log", .{});
        defer output.close(std.testing.io);
        var child = try subprocess.spawn(std.testing.io, a, if (file_log) &.{ binary, "-c", "config.json" } else &.{binary}, tmp.dir(), output);
        defer process.cleanupChild(&child);
        const filename = if (file_log) "dns.log" else "output.log";
        try process.waitForStartup(&tmp, filename);
        try process.stopGracefully(&child);
        const log = try tmp.dir().readFileAlloc(std.testing.io, filename, a, .limited(1024 * 1024));
        try contains(log, "服务已启动");
        // Exercise a marker split at the scanner's read boundary using the real startup log.
        const marker = "服务已启动";
        const record_tag = "] [app.server] [INFO ] ";
        const marker_offset = std.mem.indexOf(u8, log, record_tag ++ marker ++ "\n").? + record_tag.len;
        const record_offset = (std.mem.lastIndexOfScalar(u8, log[0..marker_offset], '\n') orelse return error.TestUnexpectedResult) + 1;
        const padding = try a.alloc(u8, 32768 - 3 - (marker_offset - record_offset));
        @memset(padding, '\n');
        try tmpdir.writeFile(tmp.dir(), "split-startup.log", try std.mem.concat(a, u8, &.{ padding, log[record_offset..] }));
        try process.waitForStartup(&tmp, "split-startup.log");
        if (file_log) {
            try contains(log, "服务主循环退出");
            try contains(log, "开始优雅关闭服务");
        } else try contains(log, "收到退出信号");
    }
}

test "CLI: TZ environment variable controls default local timezone and falls back on invalid value" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const binary = try process.resolveBinaryPath(a);
    const Case = struct { tz: []const u8, expected_offset: ?[]const u8, expect_warning: bool };
    const cases: []const Case = if (@import("builtin").os.tag == .windows)
        &.{
            .{ .tz = "UTC+05:45", .expected_offset = " +05:45] ", .expect_warning = false },
            .{ .tz = ":UTC-03:30", .expected_offset = " -03:30] ", .expect_warning = false },
            .{ .tz = "Asia/Shanghai", .expected_offset = null, .expect_warning = true },
        }
    else
        &.{
            .{ .tz = "UTC+05:45", .expected_offset = " +05:45] ", .expect_warning = false },
            .{ .tz = ":UTC-03:30", .expected_offset = " -03:30] ", .expect_warning = false },
            .{ .tz = "Etc/GMT-5", .expected_offset = " +05:00] ", .expect_warning = false },
            .{ .tz = ":Etc/GMT+4", .expected_offset = " -04:00] ", .expect_warning = false },
            .{ .tz = "Etc/WizdnsMissingZoneForRegression", .expected_offset = null, .expect_warning = true },
        };
    for (cases) |case| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tmpdir.writeFile(
            tmp.dir(),
            "config.json",
            \\{"global":{"log":{"level":"info","output":"dns.log"}},
            \\"listeners":[{"name":"tz-test","protocol":"udp","address":"127.0.0.1","port":0}],
            \\"upstreams":[{"server":{"name":"bootstrap","protocol":"udp","address":"127.0.0.1","port":53}}],"rules":[]}
            ,
        );
        var env = try std.testing.environ.createMap(a);
        try env.put("TZ", case.tz);
        {
            const stderr_file = try tmp.dir().createFile(std.testing.io, "stderr.log", .{});
            defer stderr_file.close(std.testing.io);
            var child = try std.process.spawn(std.testing.io, .{
                .argv = &.{ binary, "-c", "config.json" },
                .cwd = .{ .dir = tmp.dir() },
                .environ_map = &env,
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .{ .file = stderr_file },
            });
            defer child.kill(std.testing.io);
            try process.waitForStartup(&tmp, "dns.log");
        }
        const log = try tmp.dir().readFileAlloc(std.testing.io, "dns.log", a, .limited(1024 * 1024));
        try contains(log, "服务已启动");
        if (case.expected_offset) |offset| try contains(log, offset);
        const stderr_text = try tmp.dir().readFileAlloc(std.testing.io, "stderr.log", a, .limited(1024 * 1024));
        if (case.expect_warning) {
            try contains(stderr_text, case.tz);
        } else {
            try std.testing.expect(std.mem.indexOf(u8, stderr_text, "TZ") == null);
        }
    }
}
