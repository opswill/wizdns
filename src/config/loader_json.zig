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

        platform.compat.console.print("错误位置: 第 {d} 行, 第 {d} 列\n", .{ line, column });
        showErrorContext(content, line, column);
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

/// 显示 JSON 错误位置的上下文（前后各 2 行）
fn showErrorContext(content: []const u8, error_line: u64, error_column: u64) void {
    var line_num: u64 = 1;
    var line_start: usize = 0;
    var lines_buffer: [5]struct { num: u64, content: []const u8 } = undefined;
    var lines_count: usize = 0;

    var i: usize = 0;
    while (i <= content.len) : (i += 1) {
        const at_end = i == content.len;
        const is_newline = !at_end and content[i] == '\n';

        if (is_newline or at_end) {
            var line_end = i;
            if (line_end > line_start and content[line_end - 1] == '\r') {
                line_end -= 1;
            }
            const line_content = content[line_start..line_end];
            const start_line = if (error_line >= 2) error_line - 2 else 1;
            const end_line = error_line + 2;

            if (line_num >= start_line and line_num <= end_line and lines_count < lines_buffer.len) {
                lines_buffer[lines_count] = .{ .num = line_num, .content = line_content };
                lines_count += 1;
            }

            if (line_num > end_line) break;

            line_start = i + 1;
            line_num += 1;
        }
    }

    if (lines_count == 0) return;

    const max_context_line: usize = 160;
    const window_radius: usize = 80;

    platform.compat.console.print("\n错误位置上下文:\n", .{});
    for (lines_buffer[0..lines_count]) |line_info| {
        const marker = if (line_info.num == error_line) ">" else " ";
        if (line_info.num == error_line) {
            const col_idx: usize = @intCast(@min(if (error_column > 0) error_column - 1 else 0, @as(u64, line_info.content.len)));
            const win_start = col_idx -| window_radius;
            const win_end = @min(line_info.content.len, col_idx + window_radius);
            const prefix = if (win_start > 0) "..." else "";
            const suffix = if (win_end < line_info.content.len) "..." else "";
            const caret_offset = prefix.len + (col_idx - win_start);
            var pad_buf: [window_radius + 4]u8 = @splat(' ');
            const pad_len = @min(caret_offset, pad_buf.len);
            platform.compat.console.print("  {s} {d:>4} | {s}{s}{s}\n", .{ marker, line_info.num, prefix, line_info.content[win_start..win_end], suffix });
            platform.compat.console.print("       | {s}^\n", .{pad_buf[0..pad_len]});
        } else if (line_info.content.len > max_context_line) {
            platform.compat.console.print("  {s} {d:>4} | {s}...\n", .{ marker, line_info.num, line_info.content[0..max_context_line] });
        } else {
            platform.compat.console.print("  {s} {d:>4} | {s}\n", .{ marker, line_info.num, line_info.content });
        }
    }
}
