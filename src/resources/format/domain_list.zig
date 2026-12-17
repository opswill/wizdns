// Plain-text domain list parser supporting exact names, `*.` wildcards, and `/regex/` entries.
const std = @import("std");
const text_validation = @import("text_validation.zig");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const compact = @import("../index/mod.zig");
const srs_matcher = @import("../query/matcher.zig");
const pcre2 = @import("../../platform/mod.zig").bindings.regex;
const dns_name = @import("../../wire/dns/mod.zig").name;

const SCOPE = "resource.format.domain_list";

pub const CompactParseResult = struct {
    matcher: ?srs_matcher.DomainMatcher,
    regex_entries: []types.DomainEntry,

    pub fn deinit(self: *CompactParseResult, allocator: std.mem.Allocator) void {
        if (self.matcher) |*matcher| {
            matcher.deinit(allocator);
        }
        freeOwnedRegexEntries(allocator, self.regex_entries);
    }
};

fn freeRegexEntryResources(allocator: std.mem.Allocator, entries: []const types.DomainEntry) void {
    for (entries) |entry| {
        freeRegexEntryResource(allocator, entry);
    }
}

fn freeRegexEntryResource(allocator: std.mem.Allocator, entry: types.DomainEntry) void {
    if (entry.regex_code) |code| pcre2.pcre2_code_free_8(code);
    allocator.free(entry.domain);
}

fn freeOwnedRegexEntries(allocator: std.mem.Allocator, entries: []const types.DomainEntry) void {
    freeRegexEntryResources(allocator, entries);
    allocator.free(entries);
}

fn createRegexEntry(
    allocator: std.mem.Allocator,
    pattern: []const u8,
) !types.DomainEntry {
    const pattern_copy = try allocator.dupe(u8, pattern);
    errdefer allocator.free(pattern_copy);

    var diagnostic: pcre2.CompileDiagnostic = .{};
    const regex_code = pcre2.compileDomainCode(pattern_copy, &diagnostic) catch |err| {
        if (err == error.OutOfMemory) return err;
        logger.err(SCOPE, "Regex compile failed (code {d}, offset {d}): {s}", .{ diagnostic.code, diagnostic.offset, pattern_copy });
        return error.InvalidFormat;
    };

    return .{
        .domain = pattern_copy,
        .is_regex = true,
        .ip = null,
        .regex_code = regex_code,
    };
}

pub fn parseToMatcher(
    allocator: std.mem.Allocator,
    content: []const u8,
) !CompactParseResult {
    try text_validation.validateNotJsonFormat(SCOPE, "domain_list", "域名列表（每行一个域名）", content);

    // 使用临时 arena 构建 matcher，避免大量临时分配常驻内存
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temp_allocator = arena.allocator();

    var domains = std.ArrayList([]const u8).empty;
    errdefer domains.deinit(temp_allocator);
    var suffixes = std.ArrayList([]const u8).empty;
    errdefer suffixes.deinit(temp_allocator);
    var regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer {
        freeRegexEntryResources(allocator, regex_entries.items);
        regex_entries.deinit(allocator);
    }

    var line_iter = std.mem.splitScalar(u8, content, '\n');
    var line_num: usize = 0;

    while (line_iter.next()) |line_raw| {
        line_num += 1;
        const line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);
        if (line.len == 0) continue;
        if (line[0] == '#') continue;

        var is_regex = false;
        var domain = line;

        if (line.len >= 3 and line[0] == '/' and line[line.len - 1] == '/') {
            is_regex = true;
            domain = line[1 .. line.len - 1];
        } else {
            if (text_validation.looksLikeIpAddress(line)) {
                logger.err(SCOPE, "第 {d} 行：格式错误，'domain_list' 应为域名，但检测到 IP 地址：{s}", .{ line_num, line });
                return error.InvalidFormat;
            }
            for (line) |c| {
                if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '-' and c != '*' and c != '_') {
                    logger.err(SCOPE, "第 {d} 行：格式错误，域名包含非法字符：{s}", .{ line_num, line });
                    return error.InvalidFormat;
                }
            }
        }

        if (is_regex) {
            const entry = try createRegexEntry(allocator, domain);
            regex_entries.append(allocator, entry) catch |err| {
                freeRegexEntryResource(allocator, entry);
                return err;
            };
            continue;
        }

        const is_wildcard = domain.len > 2 and domain[0] == '*' and domain[1] == '.';
        if ((!is_wildcard and std.mem.findScalar(u8, domain, '*') != null) or (is_wildcard and std.mem.findScalar(u8, domain[2..], '*') != null)) {
            logger.err(SCOPE, "Line {d}: only '*.' prefix wildcards are supported: {s}", .{ line_num, line });
            return error.InvalidFormat;
        }
        const plain_domain = if (is_wildcard) domain[2..] else domain;
        if (is_wildcard and (plain_domain.len == 0 or plain_domain[0] == '.')) {
            logger.err(SCOPE, "Line {d}: invalid wildcard domain '{s}'", .{ line_num, line });
            return error.InvalidFormat;
        }
        _ = dns_name.encodedWireLength(plain_domain) catch |err| {
            logger.err(SCOPE, "Line {d}: invalid domain '{s}': {}", .{ line_num, line, err });
            return error.InvalidFormat;
        };
        const lower_domain = try dns_name.normalizeLowerWithoutTrailingDotAlloc(temp_allocator, plain_domain);
        if (is_wildcard) {
            try suffixes.append(temp_allocator, lower_domain);
        } else {
            try domains.append(temp_allocator, lower_domain);
        }
    }

    var matcher = try compact.domain_builder.buildMatcherWithAlloc(temp_allocator, allocator, domains.items, suffixes.items);
    errdefer if (matcher) |*m| m.deinit(allocator);

    const owned_regex_entries = try regex_entries.toOwnedSlice(allocator);

    return .{
        .matcher = matcher,
        .regex_entries = owned_regex_entries,
    };
}
