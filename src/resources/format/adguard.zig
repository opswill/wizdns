// AdGuard DNS filter list parser compiling rules into succinct matchers and regex lists.
const std = @import("std");
const types = @import("../types.zig");
const adguard_rule_parse = @import("adguard_rule_parse.zig");
const logger = @import("../../observability/logger.zig");
const compact = @import("../index/mod.zig");
const srs_matcher = @import("../query/matcher.zig");
const regex = @import("regex_entries.zig");

const SCOPE = "resource.format.adguard";

pub const CompactParseResult = struct {
    matcher: ?srs_matcher.AdGuardMatcher,
    exclude_matcher: ?srs_matcher.AdGuardMatcher,
    important_matcher: ?srs_matcher.AdGuardMatcher,
    important_exclude_matcher: ?srs_matcher.AdGuardMatcher,
    regex_entries: []types.DomainEntry,
    exclude_regex_entries: []types.DomainEntry,
    important_regex_entries: []types.DomainEntry,
    important_exclude_regex_entries: []types.DomainEntry,

    pub fn deinit(self: *CompactParseResult, allocator: std.mem.Allocator) void {
        if (self.matcher) |*matcher| matcher.deinit(allocator);
        if (self.exclude_matcher) |*matcher| matcher.deinit(allocator);
        if (self.important_matcher) |*matcher| matcher.deinit(allocator);
        if (self.important_exclude_matcher) |*matcher| matcher.deinit(allocator);

        types.DomainEntry.freeSlice(allocator, self.regex_entries);
        types.DomainEntry.freeSlice(allocator, self.exclude_regex_entries);
        types.DomainEntry.freeSlice(allocator, self.important_regex_entries);
        types.DomainEntry.freeSlice(allocator, self.important_exclude_regex_entries);
    }
};

pub fn parseToMatcher(
    allocator: std.mem.Allocator,
    content: []const u8,
) !CompactParseResult {
    // Keep temporary allocations out of the published matcher.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temp_allocator = arena.allocator();

    var regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer regex.deinitList(allocator, &regex_entries);

    var exclude_regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer regex.deinitList(allocator, &exclude_regex_entries);

    var important_regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer regex.deinitList(allocator, &important_regex_entries);

    var important_exclude_regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer regex.deinitList(allocator, &important_exclude_regex_entries);

    var matcher_rules = std.ArrayList([]const u8).empty;
    var exclude_matcher_rules = std.ArrayList([]const u8).empty;
    var important_matcher_rules = std.ArrayList([]const u8).empty;
    var important_exclude_matcher_rules = std.ArrayList([]const u8).empty;

    var line_iter = std.mem.splitScalar(u8, content, '\n');
    var line_num: usize = 0;
    var skipped_modifier: usize = 0;
    var skipped_invalid: usize = 0;
    var skipped_unsupported: usize = 0;

    while (line_iter.next()) |line_raw| {
        line_num += 1;
        const line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);
        if (line.len == 0) continue;
        if (line[0] == '!' or line[0] == '#') continue;

        if (try adguard_rule_parse.parseHostLineDomains(temp_allocator, line, &matcher_rules)) {
            continue;
        }

        const modifier_before = skipped_modifier;
        const invalid_before = skipped_invalid;
        const parsed = try adguard_rule_parse.parseLine(temp_allocator, line, &skipped_modifier, &skipped_invalid);
        if (parsed) |p| {
            if (p.is_regex) {
                const list = if (p.is_important)
                    (if (p.is_exclude) &important_exclude_regex_entries else &important_regex_entries)
                else if (p.is_exclude) &exclude_regex_entries else &regex_entries;
                try regex.append(SCOPE, "AdGuard regex", allocator, list, p.rule_line);
                temp_allocator.free(p.rule_line);
            } else {
                if (p.is_important and p.is_exclude) {
                    try important_exclude_matcher_rules.append(temp_allocator, p.rule_line);
                } else if (p.is_important) {
                    try important_matcher_rules.append(temp_allocator, p.rule_line);
                } else if (p.is_exclude) {
                    try exclude_matcher_rules.append(temp_allocator, p.rule_line);
                } else {
                    try matcher_rules.append(temp_allocator, p.rule_line);
                }
            }
        } else {
            if (modifier_before == skipped_modifier and invalid_before == skipped_invalid) {
                logger.warn(SCOPE, "Line {d}: unrecognized AdGuard rule: {s}", .{ line_num, line });
                skipped_unsupported += 1;
            }
        }
    }

    var matcher = try compact.adguard_builder.buildMatcherWithAlloc(temp_allocator, allocator, matcher_rules.items);
    errdefer if (matcher) |*m| m.deinit(allocator);
    var exclude_matcher = try compact.adguard_builder.buildMatcherWithAlloc(temp_allocator, allocator, exclude_matcher_rules.items);
    errdefer if (exclude_matcher) |*m| m.deinit(allocator);
    var important_matcher = try compact.adguard_builder.buildMatcherWithAlloc(temp_allocator, allocator, important_matcher_rules.items);
    errdefer if (important_matcher) |*m| m.deinit(allocator);
    var important_exclude_matcher = try compact.adguard_builder.buildMatcherWithAlloc(temp_allocator, allocator, important_exclude_matcher_rules.items);
    errdefer if (important_exclude_matcher) |*m| m.deinit(allocator);

    if (skipped_modifier > 0) {
        logger.info(SCOPE, "跳过 {d} 条带修饰符且不支持的规则", .{skipped_modifier});
    }
    if (skipped_invalid > 0) {
        logger.info(SCOPE, "跳过 {d} 条非法规则（路径/查询/无效域名等）", .{skipped_invalid});
    }
    if (skipped_unsupported > 0) {
        logger.warn(SCOPE, "跳过 {d} 条无法识别的规则", .{skipped_unsupported});
    }

    const owned_regex_entries = try regex_entries.toOwnedSlice(allocator);
    errdefer types.DomainEntry.freeSlice(allocator, owned_regex_entries);
    const owned_exclude_regex_entries = try exclude_regex_entries.toOwnedSlice(allocator);
    errdefer types.DomainEntry.freeSlice(allocator, owned_exclude_regex_entries);
    const owned_important_regex_entries = try important_regex_entries.toOwnedSlice(allocator);
    errdefer types.DomainEntry.freeSlice(allocator, owned_important_regex_entries);
    const owned_important_exclude_regex_entries = try important_exclude_regex_entries.toOwnedSlice(allocator);

    return .{
        .matcher = matcher,
        .exclude_matcher = exclude_matcher,
        .important_matcher = important_matcher,
        .important_exclude_matcher = important_exclude_matcher,
        .regex_entries = owned_regex_entries,
        .exclude_regex_entries = owned_exclude_regex_entries,
        .important_regex_entries = owned_important_regex_entries,
        .important_exclude_regex_entries = owned_important_exclude_regex_entries,
    };
}
