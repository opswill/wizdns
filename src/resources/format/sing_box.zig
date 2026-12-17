// sing-box binary ruleset (.srs) parser retaining DNS domain and IP matching structures.
const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const sing_box_reader = @import("sing_box_reader.zig");
const srs_matcher = @import("../query/matcher.zig");

const SCOPE = "resource.format.sing_box";
const MAX_LOGICAL_DEPTH: usize = 128;
const MAX_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;
const MAX_RULE_NODES: usize = 1_000_000;

const magic_bytes = [_]u8{ 0x53, 0x52, 0x53 }; // "SRS"

const ruleItemQueryType: u8 = 0;
const ruleItemNetwork: u8 = 1;
const ruleItemDomain: u8 = 2;
const ruleItemDomainKeyword: u8 = 3;
const ruleItemDomainRegex: u8 = 4;
const ruleItemSourceIPCIDR: u8 = 5;
const ruleItemIPCIDR: u8 = 6;
const ruleItemSourcePort: u8 = 7;
const ruleItemSourcePortRange: u8 = 8;
const ruleItemPort: u8 = 9;
const ruleItemPortRange: u8 = 10;
const ruleItemProcessName: u8 = 11;
const ruleItemProcessPath: u8 = 12;
const ruleItemPackageName: u8 = 13;
const ruleItemWIFISSID: u8 = 14;
const ruleItemWIFIBSSID: u8 = 15;
const ruleItemAdGuardDomain: u8 = 16;
const ruleItemProcessPathRegex: u8 = 17;
const ruleItemNetworkType: u8 = 18;
const ruleItemNetworkIsExpensive: u8 = 19;
const ruleItemNetworkIsConstrained: u8 = 20;
const ruleItemNetworkInterfaceAddress: u8 = 21;
const ruleItemDefaultInterfaceAddress: u8 = 22;
const ruleItemFinal: u8 = 0xFF;

const readExact = sing_box_reader.readExact;
const readUvarint = sing_box_reader.readUvarint;
const readVarbinStringSlice = sing_box_reader.readVarbinStringSlice;
const skipPrefix = sing_box_reader.skipPrefix;
const skipVarbinStringSlice = sing_box_reader.skipVarbinStringSlice;
const skipVarbinU16Slice = sing_box_reader.skipVarbinU16Slice;
const skipVarbinU8Slice = sing_box_reader.skipVarbinU8Slice;
const readSuccinctSet = sing_box_reader.readSuccinctSet;
const readIPSetToRanges = sing_box_reader.readIPSetToRanges;
const skipIPSet = sing_box_reader.skipIPSet;

fn addRegexEntry(
    allocator: std.mem.Allocator,
    regex_list: *std.ArrayList(types.DomainEntry),
    pattern: []const u8,
) !void {
    const pcre2 = @import("../../platform/mod.zig").bindings.regex;
    const pattern_copy = try allocator.dupe(u8, pattern);
    errdefer allocator.free(pattern_copy);

    var diagnostic: pcre2.CompileDiagnostic = .{};
    const regex_code = pcre2.compileDomainCode(pattern_copy, &diagnostic) catch |err| {
        if (err == error.OutOfMemory) return err;
        logger.err(SCOPE, "Regex compile failed (code {d}, offset {d}): {s}", .{ diagnostic.code, diagnostic.offset, pattern });
        return error.InvalidFormat;
    };
    errdefer pcre2.pcre2_code_free_8(regex_code);

    try regex_list.append(allocator, .{
        .domain = pattern_copy,
        .is_regex = true,
        .regex_code = regex_code,
    });
}

pub fn parse(allocator: std.mem.Allocator, content: []const u8) !types.ResourceData {
    var reader: std.Io.Reader = .fixed(content);

    var magic: [3]u8 = undefined;
    try readExact(&reader, &magic);
    if (!std.mem.eql(u8, &magic, &magic_bytes)) {
        logger.err(SCOPE, "Invalid SRS magic bytes", .{});
        return error.InvalidFormat;
    }

    const version = try reader.takeByte();
    if (version == 0 or version > 4) {
        logger.err(SCOPE, "Unsupported SRS version: {d}", .{version});
        return error.UnsupportedVersion;
    }

    var window_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var zlib_stream: std.compress.flate.Decompress = .init(&reader, .zlib, &window_buf);
    var checksum_buffer: [4096]u8 = undefined;
    var checked = std.Io.Reader.Hashed(std.hash.Adler32).init(&zlib_stream.reader, .{}, &checksum_buffer);
    var limit_buffer: [4096]u8 = undefined;
    var limited = checked.reader.limited(.limited(MAX_DECOMPRESSED_BYTES + 1), &limit_buffer);
    const zreader = &limited.interface;

    const rule_count = try readUvarint(zreader);
    if (rule_count > MAX_RULE_NODES) return error.InvalidFormat;

    var nodes = std.ArrayList(types.SrsRuleNode).empty;
    errdefer {
        for (nodes.items) |*node| {
            deinitRuleNode(allocator, node);
        }
        nodes.deinit(allocator);
    }
    var children = std.ArrayList(u32).empty;
    errdefer children.deinit(allocator);
    var root_rules = std.ArrayList(u32).empty;
    errdefer root_rules.deinit(allocator);

    var parse_ctx = SrsParseContext{
        .allocator = allocator,
        .nodes = &nodes,
        .children = &children,
    };

    var i: u64 = 0;
    while (i < rule_count) : (i += 1) {
        const rule_idx = try readRule(&parse_ctx, zreader, 0);
        try root_rules.append(allocator, rule_idx);
    }

    if (limited.remaining == .nothing) return error.InvalidFormat;

    // Rule count must describe the whole decoded stream, not just a valid prefix.
    if (zreader.takeByte()) |_| {
        return error.InvalidFormat;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => return err,
    }

    if (checked.hasher.adler != zlib_stream.container_metadata.zlib.adler) return error.InvalidFormat;

    logger.info(SCOPE, "解析 srs 完成：rules={d}, edges={d}", .{ nodes.items.len, children.items.len });

    if (try flattenSimpleRules(allocator, &nodes, &children, &root_rules)) |flattened| {
        return flattened;
    }

    const rules = try nodes.toOwnedSlice(allocator);
    errdefer {
        for (rules) |*node| deinitRuleNode(allocator, node);
        allocator.free(rules);
    }
    const rule_children = try children.toOwnedSlice(allocator);
    errdefer allocator.free(rule_children);
    const roots = try root_rules.toOwnedSlice(allocator);

    return .{
        .sing_box = .{
            .domain_matchers = &.{},
            .adguard_matchers = &.{},
            .adguard_exclude_matchers = &.{},
            .adguard_important_matchers = &.{},
            .adguard_important_exclude_matchers = &.{},
            .keyword_entries = &.{},
            .regex_entries = &.{},
            .adguard_exclude_regex_entries = &.{},
            .adguard_important_regex_entries = &.{},
            .adguard_important_exclude_regex_entries = &.{},
            .addr_ranges_v4 = &.{},
            .addr_ranges_v6 = &.{},
            .rules = rules,
            .rule_children = rule_children,
            .root_rules = roots,
            .allocator = allocator,
        },
    };
}

const SrsParseContext = struct {
    allocator: std.mem.Allocator,
    nodes: *std.ArrayList(types.SrsRuleNode),
    children: *std.ArrayList(u32),
};

fn deinitRuleNode(allocator: std.mem.Allocator, node: *types.SrsRuleNode) void {
    const pcre2 = platform.bindings.regex;

    for (node.domain_matchers) |*matcher| matcher.deinit(allocator);
    allocator.free(node.domain_matchers);

    for (node.adguard_matchers) |*matcher| matcher.deinit(allocator);
    allocator.free(node.adguard_matchers);

    for (node.keyword_entries) |item| allocator.free(item);
    allocator.free(node.keyword_entries);

    for (node.regex_entries) |entry| {
        if (entry.regex_code) |code| pcre2.pcre2_code_free_8(code);
        allocator.free(entry.domain);
    }
    allocator.free(node.regex_entries);

    allocator.free(node.addr_ranges_v4);
    allocator.free(node.addr_ranges_v6);
}

fn flattenSimpleRules(
    allocator: std.mem.Allocator,
    nodes: *std.ArrayList(types.SrsRuleNode),
    children: *std.ArrayList(u32),
    root_rules: *std.ArrayList(u32),
) !?types.ResourceData {
    if (!canFlattenSimpleRules(nodes.items, children.items, root_rules.items)) return null;

    var domain_matcher_count: usize = 0;
    var adguard_matcher_count: usize = 0;
    var keyword_count: usize = 0;
    var regex_count: usize = 0;
    var addr_v4_count: usize = 0;
    var addr_v6_count: usize = 0;
    for (root_rules.items) |root_idx| {
        const node = nodes.items[@intCast(root_idx)];
        domain_matcher_count += node.domain_matchers.len;
        adguard_matcher_count += node.adguard_matchers.len;
        keyword_count += node.keyword_entries.len;
        regex_count += node.regex_entries.len;
        addr_v4_count += node.addr_ranges_v4.len;
        addr_v6_count += node.addr_ranges_v6.len;
    }

    const domain_matchers = try allocator.alloc(srs_matcher.DomainMatcher, domain_matcher_count);
    errdefer allocator.free(domain_matchers);
    const adguard_matchers = try allocator.alloc(srs_matcher.AdGuardMatcher, adguard_matcher_count);
    errdefer allocator.free(adguard_matchers);
    const keywords = try allocator.alloc([]const u8, keyword_count);
    errdefer allocator.free(keywords);
    const regex_entries = try allocator.alloc(types.DomainEntry, regex_count);
    errdefer allocator.free(regex_entries);
    var addr_ranges_v4 = try allocator.alloc(types.AddrRangeV4, addr_v4_count);
    errdefer allocator.free(addr_ranges_v4);
    var addr_ranges_v6 = try allocator.alloc(types.AddrRangeV6, addr_v6_count);
    errdefer allocator.free(addr_ranges_v6);

    var domain_i: usize = 0;
    var adguard_i: usize = 0;
    var keyword_i: usize = 0;
    var regex_i: usize = 0;
    var addr_v4_i: usize = 0;
    var addr_v6_i: usize = 0;
    for (root_rules.items) |root_idx| {
        const node = &nodes.items[@intCast(root_idx)];

        @memcpy(domain_matchers[domain_i..][0..node.domain_matchers.len], node.domain_matchers);
        domain_i += node.domain_matchers.len;

        @memcpy(adguard_matchers[adguard_i..][0..node.adguard_matchers.len], node.adguard_matchers);
        adguard_i += node.adguard_matchers.len;

        @memcpy(keywords[keyword_i..][0..node.keyword_entries.len], node.keyword_entries);
        keyword_i += node.keyword_entries.len;

        @memcpy(regex_entries[regex_i..][0..node.regex_entries.len], node.regex_entries);
        regex_i += node.regex_entries.len;

        @memcpy(addr_ranges_v4[addr_v4_i..][0..node.addr_ranges_v4.len], node.addr_ranges_v4);
        addr_v4_i += node.addr_ranges_v4.len;

        @memcpy(addr_ranges_v6[addr_v6_i..][0..node.addr_ranges_v6.len], node.addr_ranges_v6);
        addr_v6_i += node.addr_ranges_v6.len;
    }

    addr_ranges_v4 = try types.sortAndMergeV4(allocator, addr_ranges_v4);
    addr_ranges_v6 = try types.sortAndMergeV6(allocator, addr_ranges_v6);

    for (root_rules.items) |root_idx| {
        const node = &nodes.items[@intCast(root_idx)];
        allocator.free(node.domain_matchers);
        allocator.free(node.adguard_matchers);
        allocator.free(node.keyword_entries);
        allocator.free(node.regex_entries);
        allocator.free(node.addr_ranges_v4);
        allocator.free(node.addr_ranges_v6);
    }

    nodes.deinit(allocator);
    children.deinit(allocator);
    root_rules.deinit(allocator);

    return .{
        .sing_box = .{
            .domain_matchers = domain_matchers,
            .adguard_matchers = adguard_matchers,
            .adguard_exclude_matchers = &.{},
            .adguard_important_matchers = &.{},
            .adguard_important_exclude_matchers = &.{},
            .keyword_entries = keywords,
            .regex_entries = regex_entries,
            .adguard_exclude_regex_entries = &.{},
            .adguard_important_regex_entries = &.{},
            .adguard_important_exclude_regex_entries = &.{},
            .addr_ranges_v4 = addr_ranges_v4,
            .addr_ranges_v6 = addr_ranges_v6,
            .rules = &.{},
            .rule_children = &.{},
            .root_rules = &.{},
            .allocator = allocator,
        },
    };
}

fn canFlattenSimpleRules(
    nodes: []const types.SrsRuleNode,
    children: []const u32,
    root_rules: []const u32,
) bool {
    if (root_rules.len == 0 or children.len != 0) return false;

    for (root_rules) |root_idx| {
        if (root_idx >= nodes.len) return false;
        const node = nodes[@intCast(root_idx)];
        if (node.kind != .default_rule or node.invert or node.has_unsupported_items) return false;

        const has_domain = node.domain_matchers.len > 0 or
            node.adguard_matchers.len > 0 or
            node.keyword_entries.len > 0 or
            node.regex_entries.len > 0;
        const has_addr = node.has_addr_items;
        if (has_domain == has_addr) return false;
    }

    return true;
}

fn readRule(ctx: *SrsParseContext, reader: *std.Io.Reader, depth: usize) anyerror!u32 {
    if (depth > MAX_LOGICAL_DEPTH or ctx.nodes.items.len >= MAX_RULE_NODES) return error.InvalidFormat;
    const rule_type = try reader.takeByte();
    return switch (rule_type) {
        0 => readDefaultRule(ctx, reader),
        1 => readLogicalRule(ctx, reader, depth),
        else => error.InvalidFormat,
    };
}

fn readLogicalRule(ctx: *SrsParseContext, reader: *std.Io.Reader, depth: usize) anyerror!u32 {
    const mode_raw = try reader.takeByte();
    const mode: types.SrsLogicalMode = switch (mode_raw) {
        0 => .and_mode,
        1 => .or_mode,
        else => return error.InvalidFormat,
    };

    const length = try readUvarint(reader);
    if (length > MAX_RULE_NODES) return error.InvalidFormat;
    var direct_children = std.ArrayList(u32).empty;
    defer direct_children.deinit(ctx.allocator);

    var i: u64 = 0;
    while (i < length) : (i += 1) {
        const child_idx = try readRule(ctx, reader, depth + 1);
        try direct_children.append(ctx.allocator, child_idx);
    }

    const invert = (try reader.takeByte()) != 0;
    // Recursive children have their own ranges; publish only our direct edges here.
    const child_start = ctx.children.items.len;
    try ctx.children.appendSlice(ctx.allocator, direct_children.items);

    const node = types.SrsRuleNode{
        .kind = .logical_rule,
        .invert = invert,
        .logical_mode = mode,
        .child_start = child_start,
        .child_len = direct_children.items.len,
        .domain_matchers = &.{},
        .adguard_matchers = &.{},
        .keyword_entries = &.{},
        .regex_entries = &.{},
        .addr_ranges_v4 = &.{},
        .addr_ranges_v6 = &.{},
        .has_addr_items = false,
        .has_unsupported_items = false,
    };

    try ctx.nodes.append(ctx.allocator, node);
    return @intCast(ctx.nodes.items.len - 1);
}

fn readDefaultRule(ctx: *SrsParseContext, reader: *std.Io.Reader) anyerror!u32 {
    var domain_matchers = std.ArrayList(srs_matcher.DomainMatcher).empty;
    errdefer {
        for (domain_matchers.items) |*m| m.deinit(ctx.allocator);
        domain_matchers.deinit(ctx.allocator);
    }
    var adguard_matchers = std.ArrayList(srs_matcher.AdGuardMatcher).empty;
    errdefer {
        for (adguard_matchers.items) |*m| m.deinit(ctx.allocator);
        adguard_matchers.deinit(ctx.allocator);
    }
    var keyword_list = std.ArrayList([]const u8).empty;
    errdefer {
        for (keyword_list.items) |item| ctx.allocator.free(item);
        keyword_list.deinit(ctx.allocator);
    }
    var regex_list = std.ArrayList(types.DomainEntry).empty;
    errdefer {
        for (regex_list.items) |*entry| {
            if (entry.regex_code) |c| platform.bindings.regex.pcre2_code_free_8(c);
            ctx.allocator.free(entry.domain);
        }
        regex_list.deinit(ctx.allocator);
    }
    var addr_ranges = std.ArrayList(types.AddrRange).empty;
    defer addr_ranges.deinit(ctx.allocator);

    var invert = false;
    var has_addr_items = false;
    var has_unsupported_items = false;
    var last_item_type: u8 = 0;
    while (true) {
        const item_type = try reader.takeByte();
        switch (item_type) {
            ruleItemQueryType => {
                try skipVarbinU16Slice(reader);
                has_unsupported_items = true;
            },
            ruleItemNetwork => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemDomain => {
                var set = try readSuccinctSet(ctx.allocator, reader);
                errdefer set.deinit(ctx.allocator);
                try domain_matchers.append(ctx.allocator, .{ .set = set });
            },
            ruleItemDomainKeyword => {
                const list = try readVarbinStringSlice(ctx.allocator, reader);
                defer ctx.allocator.free(list);
                errdefer for (list) |item| ctx.allocator.free(item);
                for (list) |item| _ = std.ascii.lowerString(item, item);
                try keyword_list.appendSlice(ctx.allocator, list);
            },
            ruleItemDomainRegex => {
                const list = try readVarbinStringSlice(ctx.allocator, reader);
                defer {
                    for (list) |item| ctx.allocator.free(item);
                    ctx.allocator.free(list);
                }
                for (list) |item| {
                    try addRegexEntry(ctx.allocator, &regex_list, item);
                }
            },
            ruleItemSourceIPCIDR => {
                try skipIPSet(reader);
                has_unsupported_items = true;
            },
            ruleItemIPCIDR => {
                try readIPSetToRanges(ctx.allocator, reader, &addr_ranges);
                has_addr_items = true;
            },
            ruleItemSourcePort => {
                try skipVarbinU16Slice(reader);
                has_unsupported_items = true;
            },
            ruleItemSourcePortRange => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemPort => {
                try skipVarbinU16Slice(reader);
                has_unsupported_items = true;
            },
            ruleItemPortRange => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemProcessName => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemProcessPath => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemProcessPathRegex => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemPackageName => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemWIFISSID => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemWIFIBSSID => {
                try skipVarbinStringSlice(reader);
                has_unsupported_items = true;
            },
            ruleItemAdGuardDomain => {
                var set = try readSuccinctSet(ctx.allocator, reader);
                errdefer set.deinit(ctx.allocator);
                try adguard_matchers.append(ctx.allocator, .{ .set = set });
            },
            ruleItemNetworkType => {
                try skipVarbinU8Slice(reader);
                has_unsupported_items = true;
            },
            ruleItemNetworkIsExpensive => {
                has_unsupported_items = true;
            },
            ruleItemNetworkIsConstrained => {
                has_unsupported_items = true;
            },
            ruleItemNetworkInterfaceAddress => {
                const size = try readUvarint(reader);
                var i: u64 = 0;
                while (i < size) : (i += 1) {
                    _ = try reader.takeByte(); // key
                    const prefix_count = try readUvarint(reader);
                    var j: u64 = 0;
                    while (j < prefix_count) : (j += 1) {
                        try skipPrefix(reader);
                    }
                }
                has_unsupported_items = true;
            },
            ruleItemDefaultInterfaceAddress => {
                const prefix_count = try readUvarint(reader);
                var j: u64 = 0;
                while (j < prefix_count) : (j += 1) {
                    try skipPrefix(reader);
                }
                has_unsupported_items = true;
            },
            ruleItemFinal => {
                invert = (try reader.takeByte()) != 0;
                break;
            },
            else => {
                logger.err(SCOPE, "未知的 rule item 类型: {d} (last={d})", .{ item_type, last_item_type });
                return error.InvalidFormat;
            },
        }
        last_item_type = item_type;
    }

    const domain_matchers_owned = try domain_matchers.toOwnedSlice(ctx.allocator);
    errdefer {
        for (domain_matchers_owned) |*matcher| matcher.deinit(ctx.allocator);
        ctx.allocator.free(domain_matchers_owned);
    }
    const adguard_matchers_owned = try adguard_matchers.toOwnedSlice(ctx.allocator);
    errdefer {
        for (adguard_matchers_owned) |*matcher| matcher.deinit(ctx.allocator);
        ctx.allocator.free(adguard_matchers_owned);
    }
    const keyword_entries = try keyword_list.toOwnedSlice(ctx.allocator);
    errdefer {
        for (keyword_entries) |item| ctx.allocator.free(item);
        ctx.allocator.free(keyword_entries);
    }
    const regex_entries = try regex_list.toOwnedSlice(ctx.allocator);
    errdefer {
        for (regex_entries) |entry| {
            if (entry.regex_code) |code| platform.bindings.regex.pcre2_code_free_8(code);
            ctx.allocator.free(entry.domain);
        }
        ctx.allocator.free(regex_entries);
    }
    const split_addr_ranges = try types.splitAddrRanges(ctx.allocator, addr_ranges.items);
    errdefer ctx.allocator.free(split_addr_ranges.v4);
    errdefer ctx.allocator.free(split_addr_ranges.v6);

    const node = types.SrsRuleNode{
        .kind = .default_rule,
        .invert = invert,
        .logical_mode = .and_mode,
        .child_start = 0,
        .child_len = 0,
        .domain_matchers = domain_matchers_owned,
        .adguard_matchers = adguard_matchers_owned,
        .keyword_entries = keyword_entries,
        .regex_entries = regex_entries,
        .addr_ranges_v4 = split_addr_ranges.v4,
        .addr_ranges_v6 = split_addr_ranges.v6,
        .has_addr_items = has_addr_items,
        .has_unsupported_items = has_unsupported_items,
    };

    try ctx.nodes.append(ctx.allocator, node);
    return @intCast(ctx.nodes.items.len - 1);
}
