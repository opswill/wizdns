// resources/format/text_validation.zig - text resource format validation helpers
const std = @import("std");

const logger = @import("../../observability/logger.zig");
const dns_resolve = @import("../../platform/mod.zig").compat.dns_resolve;

pub fn validateNotJsonFormat(
    scope: []const u8,
    format_name: []const u8,
    expected_desc: []const u8,
    content: []const u8,
) !void {
    const trimmed_content = std.mem.trim(u8, content, &std.ascii.whitespace);
    if (trimmed_content.len > 0 and trimmed_content[0] == '{') {
        logger.err(scope, "格式错误：'{s}' 格式应为纯文本 {s}，但检测到 JSON 格式", .{ format_name, expected_desc });
        return error.InvalidFormat;
    }
}

pub fn looksLikeIpAddress(line: []const u8) bool {
    const trimmed = std.mem.trim(u8, line, &std.ascii.whitespace);
    if (trimmed.len == 0) return false;

    if (dns_resolve.isIpAddress(trimmed)) return true;

    const slash_idx = std.mem.findScalar(u8, trimmed, '/') orelse return false;
    const ip_part = std.mem.trim(u8, trimmed[0..slash_idx], &std.ascii.whitespace);
    const prefix_part = std.mem.trim(u8, trimmed[slash_idx + 1 ..], &std.ascii.whitespace);
    if (ip_part.len == 0 or prefix_part.len == 0) return false;

    _ = std.fmt.parseInt(u8, prefix_part, 10) catch return false;
    return dns_resolve.isIpAddress(ip_part);
}
