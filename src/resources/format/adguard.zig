// AdGuard DNS filter list parser compiling rules into succinct matchers and regex lists.
const std = @import("std");
const types = @import("../types.zig");
const adguard_rule_parse = @import("adguard_rule_parse.zig");
const logger = @import("../../observability/logger.zig");
const compact = @import("../index/mod.zig");
const srs_matcher = @import("../query/matcher.zig");
const pcre2 = @import("../../platform/mod.zig").bindings.regex;

const SCOPE = "resource.format.adguard";

fn freeRegexEntry(allocator: std.mem.Allocator, entry: types.DomainEntry) void {
    if (entry.regex_code) |code| {
        pcre2.pcre2_code_free_8(code);
    }
    allocator.free(entry.domain);
}

fn freeRegexEntries(allocator: std.mem.Allocator, entries: []const types.DomainEntry) void {
    for (entries) |entry| {
        freeRegexEntry(allocator, entry);
    }
}

fn freeOwnedRegexEntries(allocator: std.mem.Allocator, entries: []const types.DomainEntry) void {
    freeRegexEntries(allocator, entries);
    allocator.free(entries);
}

fn createRegexEntry(
    domain: []const u8,
) !types.DomainEntry {
    var diagnostic: pcre2.CompileDiagnostic = .{};
    const regex_code = pcre2.compileDomainCode(domain, &diagnostic) catch |err| {
        if (err == error.OutOfMemory) return err;
        logger.err(SCOPE, "AdGuard regex compile failed (code {d}, offset {d}): {s}", .{ diagnostic.code, diagnostic.offset, domain });
        return error.InvalidFormat;
    };

    return .{
        .domain = domain,
        .is_regex = true,
        .ip = null,
        .regex_code = regex_code,
    };
}

fn appendRegexEntry(list: *std.ArrayList(types.DomainEntry), allocator: std.mem.Allocator, entry: types.DomainEntry) !void {
    list.append(allocator, entry) catch |err| {
        if (entry.regex_code) |code| pcre2.pcre2_code_free_8(code);
        return err;
    };
}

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

        freeOwnedRegexEntries(allocator, self.regex_entries);
        freeOwnedRegexEntries(allocator, self.exclude_regex_entries);
        freeOwnedRegexEntries(allocator, self.important_regex_entries);
        freeOwnedRegexEntries(allocator, self.important_exclude_regex_entries);
    }
};

pub fn parseToMatcher(
    allocator: std.mem.Allocator,
    content: []const u8,
) !CompactParseResult {
    // 使用临时 arena 构建 matcher，避免大量临时分配常驻内存
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temp_allocator = arena.allocator();

    var regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer {
        freeRegexEntries(allocator, regex_entries.items);
        regex_entries.deinit(allocator);
    }

    var exclude_regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer {
        freeRegexEntries(allocator, exclude_regex_entries.items);
        exclude_regex_entries.deinit(allocator);
    }

    var important_regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer {
        freeRegexEntries(allocator, important_regex_entries.items);
        important_regex_entries.deinit(allocator);
    }

    var important_exclude_regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer {
        freeRegexEntries(allocator, important_exclude_regex_entries.items);
        important_exclude_regex_entries.deinit(allocator);
    }

    var matcher_rules = std.ArrayList([]const u8).empty;
    errdefer matcher_rules.deinit(temp_allocator);
    var exclude_matcher_rules = std.ArrayList([]const u8).empty;
    errdefer exclude_matcher_rules.deinit(temp_allocator);
    var important_matcher_rules = std.ArrayList([]const u8).empty;
    errdefer important_matcher_rules.deinit(temp_allocator);
    var important_exclude_matcher_rules = std.ArrayList([]const u8).empty;
    errdefer important_exclude_matcher_rules.deinit(temp_allocator);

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
                const regex_pattern = try allocator.dupe(u8, p.rule_line);
                errdefer allocator.free(regex_pattern);
                const entry = try createRegexEntry(regex_pattern);

                if (p.is_important and p.is_exclude) {
                    try appendRegexEntry(&important_exclude_regex_entries, allocator, entry);
                } else if (p.is_important) {
                    try appendRegexEntry(&important_regex_entries, allocator, entry);
                } else if (p.is_exclude) {
                    try appendRegexEntry(&exclude_regex_entries, allocator, entry);
                } else {
                    try appendRegexEntry(&regex_entries, allocator, entry);
                }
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
    errdefer freeOwnedRegexEntries(allocator, owned_regex_entries);
    const owned_exclude_regex_entries = try exclude_regex_entries.toOwnedSlice(allocator);
    errdefer freeOwnedRegexEntries(allocator, owned_exclude_regex_entries);
    const owned_important_regex_entries = try important_regex_entries.toOwnedSlice(allocator);
    errdefer freeOwnedRegexEntries(allocator, owned_important_regex_entries);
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
