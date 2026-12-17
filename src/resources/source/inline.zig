/// 内联数据源适配器
const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");

const SCOPE = "resource.source.inline";

/// 从内联数据加载
pub fn load(
    allocator: std.mem.Allocator,
    source: types.InlineSource,
) ![]u8 {
    // 将数组转换为文本格式
    var content = std.ArrayList(u8).empty;
    errdefer content.deinit(allocator);

    for (source.data) |line| {
        try content.appendSlice(allocator, line);
        try content.append(allocator, '\n');
    }

    logger.debug(SCOPE, "从内联数据加载：{d} 字节", .{content.items.len});

    return try content.toOwnedSlice(allocator);
}
