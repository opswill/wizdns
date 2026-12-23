// Builds owned resource snapshots from decoded source content.

const std = @import("std");
const formats = @import("mod.zig");
const matcher = @import("../query/matcher.zig");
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
        .data = .{ .sing_box = .{
            .allocator = allocator,
            .addr_ranges_v4 = split_ranges.v4,
            .addr_ranges_v6 = split_ranges.v6,
        } },
        .compiled_to_srs = true,
    };
}

fn matcherSlice(comptime T: type, allocator: std.mem.Allocator, value: ?T) ![]T {
    const item = value orelse return &.{};
    return allocator.dupe(T, &.{item});
}

fn compileDomainList(allocator: std.mem.Allocator, content: []const u8) !Result {
    var parsed = try formats.domain_list.parseToMatcher(allocator, content);
    errdefer parsed.deinit(allocator);
    return .{
        .data = .{ .sing_box = .{
            .allocator = allocator,
            .domain_matchers = try matcherSlice(matcher.DomainMatcher, allocator, parsed.matcher),
            .regex_entries = parsed.regex_entries,
        } },
        .compiled_to_srs = true,
    };
}

fn compileAdguard(allocator: std.mem.Allocator, content: []const u8) !Result {
    var parsed = try formats.adguard.parseToMatcher(allocator, content);
    errdefer parsed.deinit(allocator);

    // Until all slices exist, parsed still owns the matchers and regex entries.
    const normal = try matcherSlice(matcher.AdGuardMatcher, allocator, parsed.matcher);
    errdefer allocator.free(normal);
    const exclude = try matcherSlice(matcher.AdGuardMatcher, allocator, parsed.exclude_matcher);
    errdefer allocator.free(exclude);
    const important = try matcherSlice(matcher.AdGuardMatcher, allocator, parsed.important_matcher);
    errdefer allocator.free(important);

    return .{
        .data = .{ .sing_box = .{
            .allocator = allocator,
            .adguard_matchers = normal,
            .adguard_exclude_matchers = exclude,
            .adguard_important_matchers = important,
            .adguard_important_exclude_matchers = try matcherSlice(matcher.AdGuardMatcher, allocator, parsed.important_exclude_matcher),
            .regex_entries = parsed.regex_entries,
            .adguard_exclude_regex_entries = parsed.exclude_regex_entries,
            .adguard_important_regex_entries = parsed.important_regex_entries,
            .adguard_important_exclude_regex_entries = parsed.important_exclude_regex_entries,
        } },
        .compiled_to_srs = true,
    };
}
