// Config loader diagnostics tests.

const std = @import("std");
const wizdns = @import("wizdns");

const config = wizdns.config;

test "config.loader diagnostics: invalid JSON line/column must be stable" {
    const allocator = std.testing.allocator;

    // 中文说明：loader 内部使用 std.json.Scanner + Diagnostics。
    // 这里直接复刻同一解析流程，断言行/列定位稳定（不依赖 debug print 输出）。
    const bad = @embedFile("../../fixtures/config/invalid_missing_comma.json");

    var diagnostics = std.json.Scanner.Diagnostics{};
    var scanner = std.json.Scanner.initCompleteInput(allocator, bad);
    defer scanner.deinit();
    scanner.enableDiagnostics(&diagnostics);

    _ = std.json.parseFromTokenSource(std.json.Value, allocator, &scanner, .{}) catch |err| {
        try std.testing.expectEqual(error.SyntaxError, err);

        // fixture 内容：第 3 行开头缺少逗号，错误通常定位在 "b" 的引号处。
        // line/column 为 1-based。
        try std.testing.expectEqual(@as(u32, 3), diagnostics.getLine());
        try std.testing.expectEqual(@as(u32, 3), diagnostics.getColumn());
        return;
    };

    // 如果没有报错，说明 fixture 不再是非法 JSON。
    try std.testing.expect(false);
}

test "config.loader: invalid JSON still returns SyntaxError" {
    const allocator = std.testing.allocator;

    // 中文说明：同时保证 loader.load 错误类型稳定。
    const bad = @embedFile("../../fixtures/config/invalid_missing_comma.json");

    // 走 loader 的文件读取路径（保持与生产一致）。
    const tmpdir = @import("../../support/core/tmpdir.zig");
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json", bad);

    const path = try t.pathAlloc(allocator, "config.json");
    defer allocator.free(path);

    try std.testing.expectError(error.SyntaxError, config.loader.load(std.testing.io, allocator, path));
}
