// Plain-text domain list parser supporting exact names, `*.` wildcards, and `/regex/` entries.
const std = @import("std");
const text_validation = @import("text_validation.zig");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const compact = @import("../index/mod.zig");
const srs_matcher = @import("../query/matcher.zig");
const regex = @import("regex_entries.zig");
const dns_name = @import("../../wire/dns/mod.zig").name;

const SCOPE = "resource.format.domain_list";

pub const CompactParseResult = struct {
    matcher: ?srs_matcher.DomainMatcher,
    regex_entries: []types.DomainEntry,

    pub fn deinit(self: *CompactParseResult, allocator: std.mem.Allocator) void {
        if (self.matcher) |*matcher| {
            matcher.deinit(allocator);
        }
        types.DomainEntry.freeSlice(allocator, self.regex_entries);
    }
};

pub fn parseToMatcher(
    allocator: std.mem.Allocator,
    content: []const u8,
) !CompactParseResult {
    try text_validation.validateNotJsonFormat(SCOPE, "domain_list", "域名列表（每行一个域名）", content);

    // Keep temporary allocations out of the published matcher.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temp_allocator = arena.allocator();

    var domains = std.ArrayList([]const u8).empty;
    var suffixes = std.ArrayList([]const u8).empty;
    var regex_entries = std.ArrayList(types.DomainEntry).empty;
    errdefer regex.deinitList(allocator, &regex_entries);

    var line_iter = std.mem.splitScalar(u8, content, '\n');
    var line_num: usize = 0;

    while (line_iter.next()) |line_raw| {
        line_num += 1;
        const line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);
        if (line.len == 0) continue;
        if (line[0] == '#') continue;

        if (line.len >= 3 and line[0] == '/' and line[line.len - 1] == '/') {
            try regex.append(SCOPE, "Regex", allocator, &regex_entries, line[1 .. line.len - 1]);
            continue;
        }
        if (text_validation.looksLikeIpAddress(line)) {
            logger.err(SCOPE, "第 {d} 行：格式错误，'domain_list' 应为域名，但检测到 IP 地址：{s}", .{ line_num, line });
            return error.InvalidFormat;
        }
        var needs_lowercase = false;
        for (line) |c| {
            if (std.ascii.isUpper(c)) needs_lowercase = true;
            if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '-' and c != '*' and c != '_') {
                logger.err(SCOPE, "第 {d} 行：格式错误，域名包含非法字符：{s}", .{ line_num, line });
                return error.InvalidFormat;
            }
        }
        const is_wildcard = line.len > 2 and std.mem.startsWith(u8, line, "*.");
        const plain_domain = if (is_wildcard) line[2..] else line;
        if (std.mem.findScalar(u8, plain_domain, '*') != null) {
            logger.err(SCOPE, "Line {d}: only '*.' prefix wildcards are supported: {s}", .{ line_num, line });
            return error.InvalidFormat;
        }
        if (is_wildcard and plain_domain[0] == '.') {
            logger.err(SCOPE, "Line {d}: invalid wildcard domain '{s}'", .{ line_num, line });
            return error.InvalidFormat;
        }
        _ = dns_name.encodedWireLength(plain_domain) catch |err| {
            logger.err(SCOPE, "Line {d}: invalid domain '{s}': {}", .{ line_num, line, err });
            return error.InvalidFormat;
        };
        // The builder copies keys before the source buffer is released.
        const lower_domain = if (needs_lowercase)
            try dns_name.normalizeLowerWithoutTrailingDotAlloc(temp_allocator, plain_domain)
        else
            std.mem.cutSuffix(u8, plain_domain, ".") orelse plain_domain;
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
