// JSON value tree loading with source diagnostics for config loader.

const std = @import("std");
const common = @import("diagnostics.zig");
const platform = @import("../platform/mod.zig");

const SCOPE = "config.loader";

pub fn parseValueTree(allocator: std.mem.Allocator, path: []const u8, content: []const u8) !std.json.Parsed(std.json.Value) {
    var diagnostics = std.json.Scanner.Diagnostics{};
    var scanner = std.json.Scanner.initCompleteInput(allocator, content);
    defer scanner.deinit();
    scanner.enableDiagnostics(&diagnostics);

    return std.json.parseFromTokenSource(std.json.Value, allocator, &scanner, .{}) catch |err| {
        const line = diagnostics.getLine();
        const column = diagnostics.getColumn();

        common.reportLoadError(SCOPE, "", "JSON 解析失败 ({s}): {}", .{ path, err });

        // Malformed input cannot be reliably redacted, so never echo source lines.
        platform.compat.console.print("错误位置: 第 {d} 行, 第 {d} 列\n", .{ line, column });
        printParseHint(err);

        return err;
    };
}

fn printParseHint(err: anyerror) void {
    switch (err) {
        error.SyntaxError => {
            platform.compat.console.print("\n提示: JSON 语法错误，请检查:\n", .{});
            platform.compat.console.print("  - 逗号、引号、括号是否正确匹配\n", .{});
            platform.compat.console.print("  - 对象/数组最后一个元素后不应有逗号\n", .{});
        },
        error.DuplicateField => {
            platform.compat.console.print("\n提示: JSON 对象中存在重复的字段名\n", .{});
            platform.compat.console.print("  - 每个对象的键名必须唯一\n", .{});
        },
        error.UnexpectedEndOfInput => {
            platform.compat.console.print("\n提示: 文件意外结束，可能缺少 }} 或 ]\n", .{});
        },
        else => {},
    }
}
