// resources/format/build_data.zig - parse or compile resource content

const std = @import("std");
const formats = @import("mod.zig");
const sing_box_assembly = @import("sing_box_assembly.zig");
const types = @import("../types.zig");

pub const Result = struct {
    data: types.ResourceData,
    compiled_to_srs: bool,
};

pub fn fromContent(
    allocator: std.mem.Allocator,
    content: []const u8,
    format: types.ResourceFormat,
) !Result {
    return switch (format) {
        .addr_list => compileAddrList(allocator, content),
        .domain_list => compileDomainList(allocator, content),
        .adguard => compileAdguard(allocator, content),
        .hosts => .{ .data = try formats.hosts.parse(allocator, content), .compiled_to_srs = false },
        .sing_box => .{ .data = try formats.sing_box.parse(allocator, content), .compiled_to_srs = false },
        .zone_file => .{ .data = try formats.zone_file.parse(allocator, content), .compiled_to_srs = false },
    };
}

fn compileAddrList(allocator: std.mem.Allocator, content: []const u8) !Result {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const split_ranges = try formats.addr_list.parseToSplitAddrRangesWithAllocator(arena.allocator(), allocator, content);
    return .{
        .data = sing_box_assembly.compileFromSplitAddrRanges(allocator, split_ranges),
        .compiled_to_srs = true,
    };
}

fn compileDomainList(allocator: std.mem.Allocator, content: []const u8) !Result {
    var parsed = try formats.domain_list.parseToMatcher(allocator, content);
    // 编译失败时统一回收 parseToMatcher 返回的 matcher/regex 资源，避免 manager 维护细碎释放链。
    errdefer parsed.deinit(allocator);
    return .{
        .data = try sing_box_assembly.assembleFromParts(allocator, parsed.matcher, null, parsed.regex_entries),
        .compiled_to_srs = true,
    };
}

fn compileAdguard(allocator: std.mem.Allocator, content: []const u8) !Result {
    var parsed = try formats.adguard.parseToMatcher(allocator, content);
    // AdGuard 编译分支同样统一由结果对象负责错误回滚，后续扩展字段时只需维护单点释放逻辑。
    errdefer parsed.deinit(allocator);
    return .{
        .data = try sing_box_assembly.assembleFromAdguardPolicy(
            allocator,
            parsed.matcher,
            parsed.exclude_matcher,
            parsed.important_matcher,
            parsed.important_exclude_matcher,
            parsed.regex_entries,
            parsed.exclude_regex_entries,
            parsed.important_regex_entries,
            parsed.important_exclude_regex_entries,
        ),
        .compiled_to_srs = true,
    };
}
