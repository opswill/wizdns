// sing-box ruleset domain and address matching helpers.

const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const dns_name = @import("../../wire/dns/mod.zig").name;
const dns_resolve = platform.compat.dns_resolve;
const socket = platform.compat.socket;
const pcre2 = platform.bindings.regex;
const srs_matcher = @import("../query/matcher.zig");

const SCOPE = "resource.format.sing_box";

const RegexScratch = struct {
    scratch: ?pcre2.MatchScratch = null,

    fn deinit(self: *RegexScratch) void {
        if (self.scratch) |*s| s.deinit();
    }

    fn matchCode(self: *RegexScratch, code: *const pcre2.pcre2_code, pattern: []const u8, query_lower: []const u8) !bool {
        if (self.scratch == null) {
            self.scratch = try pcre2.MatchScratch.init();
        }
        return self.scratch.?.match(code, query_lower) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {
                logger.warn(SCOPE, "Regex match limit reached; treating as non-match: pattern={s} domain={s} error={s}", .{
                    pattern,
                    query_lower,
                    @errorName(err),
                });
                return false;
            },
        };
    }
};

pub fn match(data: *const types.ResourceData, query_domain: []const u8) !bool {
    const srs_data = switch (data.*) {
        .sing_box => |s| s,
        else => return false,
    };

    var domain_lower_buf: [dns_name.MAX_TEXT_BYTES]u8 = undefined;
    const query_lower = try dns_name.normalizeLowerWithoutTrailingDotInto(query_domain, &domain_lower_buf);

    var regex_scratch = RegexScratch{};
    defer regex_scratch.deinit();

    if (srs_data.rules.len > 0) {
        for (srs_data.root_rules) |root_idx| {
            if ((try evalRuleDomain(srs_data.rules, srs_data.rule_children, root_idx, query_lower, &regex_scratch)) orelse false) {
                return true;
            }
        }
        return false;
    }

    if (try hasAdguardBucketMatch(srs_data.adguard_important_exclude_matchers, srs_data.adguard_important_exclude_regex_entries, query_lower, &regex_scratch)) {
        return false;
    }
    if (try hasAdguardBucketMatch(srs_data.adguard_important_matchers, srs_data.adguard_important_regex_entries, query_lower, &regex_scratch)) {
        return true;
    }
    if (try hasAdguardBucketMatch(srs_data.adguard_exclude_matchers, srs_data.adguard_exclude_regex_entries, query_lower, &regex_scratch)) {
        return false;
    }

    for (srs_data.domain_matchers) |*matcher| {
        if (matcher.match(query_lower)) return true;
    }

    for (srs_data.adguard_matchers) |*matcher| {
        if (matcher.match(query_lower)) return true;
    }

    for (srs_data.keyword_entries) |keyword| {
        if (std.mem.find(u8, query_lower, keyword) != null) return true;
    }

    if (try matchRegexEntries(srs_data.regex_entries, query_lower, &regex_scratch)) return true;

    return false;
}

pub fn matchAddr(data: *const types.ResourceData, query_addr: dns_resolve.Address) bool {
    const srs_data = switch (data.*) {
        .sing_box => |s| s,
        else => return false,
    };

    if (srs_data.rules.len > 0) {
        for (srs_data.root_rules) |root_idx| {
            if (evalRuleAddr(srs_data.rules, srs_data.rule_children, root_idx, query_addr) orelse false) {
                return true;
            }
        }
        return false;
    }

    return matchAddrInSplitRanges(srs_data.addr_ranges_v4, srs_data.addr_ranges_v6, query_addr);
}

// Null preserves unsupported or cross-dimension conditions through nested inversion.
fn evalRuleDomain(
    rules: []const types.SrsRuleNode,
    children: []const u32,
    idx: u32,
    query_lower: []const u8,
    regex_scratch: *RegexScratch,
) !?bool {
    const node = rules[@intCast(idx)];
    if (node.has_unsupported_items) return null;
    if (node.kind == .default_rule) return try evalDefaultRuleDomain(node, query_lower, regex_scratch);

    const decisive = node.logical_mode == .or_mode;
    var unknown = false;
    for (children[node.child_start..][0..node.child_len]) |child| {
        if (try evalRuleDomain(rules, children, child, query_lower, regex_scratch)) |matched| {
            if (matched == decisive) return matched != node.invert;
        } else {
            unknown = true;
        }
    }
    return if (unknown) null else !decisive != node.invert;
}

fn evalRuleAddr(
    rules: []const types.SrsRuleNode,
    children: []const u32,
    idx: u32,
    query_addr: dns_resolve.Address,
) ?bool {
    const node = rules[@intCast(idx)];
    if (node.has_unsupported_items) return null;
    if (node.kind == .default_rule) return evalDefaultRuleAddr(node, query_addr);

    const decisive = node.logical_mode == .or_mode;
    var unknown = false;
    for (children[node.child_start..][0..node.child_len]) |child| {
        if (evalRuleAddr(rules, children, child, query_addr)) |matched| {
            if (matched == decisive) return matched != node.invert;
        } else {
            unknown = true;
        }
    }
    return if (unknown) null else !decisive != node.invert;
}

fn evalDefaultRuleDomain(node: types.SrsRuleNode, query_lower: []const u8, regex_scratch: *RegexScratch) !?bool {
    const has_domain_group = node.domain_matchers.len > 0 or
        node.adguard_matchers.len > 0 or
        node.keyword_entries.len > 0 or
        node.regex_entries.len > 0;
    const has_non_empty_addr = node.addr_ranges_v4.len > 0 or node.addr_ranges_v6.len > 0;

    if (node.has_addr_items and !has_non_empty_addr) {
        // Explicit empty IP set can never match any address.
        return false != node.invert;
    }

    if (has_domain_group) {
        var matched = false;
        for (node.domain_matchers) |*matcher| {
            if (matcher.match(query_lower)) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            for (node.adguard_matchers) |*matcher| {
                if (matcher.match(query_lower)) {
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            for (node.keyword_entries) |keyword| {
                if (std.mem.find(u8, query_lower, keyword) != null) {
                    matched = true;
                    break;
                }
            }
        }
        if (!matched and try matchRegexEntries(node.regex_entries, query_lower, regex_scratch)) {
            matched = true;
        }
        if (node.has_addr_items) {
            // Conjunction with an unknown non-empty IP predicate: false short-circuits, true is unknown.
            if (!matched) return false != node.invert;
            return null;
        }
        return matched != node.invert;
    }

    if (node.has_addr_items) {
        // Non-empty IP-only rule cannot be decided from domain alone.
        return null;
    }

    return !node.invert;
}

fn evalDefaultRuleAddr(node: types.SrsRuleNode, query_addr: dns_resolve.Address) ?bool {
    const has_domain_group = node.domain_matchers.len > 0 or
        node.adguard_matchers.len > 0 or
        node.keyword_entries.len > 0 or
        node.regex_entries.len > 0;

    if (has_domain_group) {
        if (node.has_addr_items) {
            const addr_matched = matchAddrInSplitRanges(node.addr_ranges_v4, node.addr_ranges_v6, query_addr);
            if (!addr_matched) return false != node.invert;
            return null;
        }
        // Domain-only rule cannot be decided from address alone.
        return null;
    }

    if (node.has_addr_items) {
        return matchAddrInSplitRanges(node.addr_ranges_v4, node.addr_ranges_v6, query_addr) != node.invert;
    }

    return !node.invert;
}

fn matchRegexEntries(regex_entries: []const types.DomainEntry, query_lower: []const u8, regex_scratch: *RegexScratch) !bool {
    for (regex_entries) |entry| {
        if (!entry.is_regex) continue;
        if (entry.regex_code) |code| {
            if (try regex_scratch.matchCode(code, entry.domain, query_lower)) {
                return true;
            }
        }
    }
    return false;
}

fn hasAdguardBucketMatch(
    matchers: []const srs_matcher.AdGuardMatcher,
    regex_entries: []const types.DomainEntry,
    query_lower: []const u8,
    regex_scratch: *RegexScratch,
) !bool {
    for (matchers) |*matcher| {
        if (matcher.match(query_lower)) return true;
    }
    return matchRegexEntries(regex_entries, query_lower, regex_scratch);
}

fn matchAddrInSplitRanges(
    ranges_v4: []const types.AddrRangeV4,
    ranges_v6: []const types.AddrRangeV6,
    query_addr: dns_resolve.Address,
) bool {
    var buf: [16]u8 = undefined;
    const info = addrToBytes(query_addr, &buf) orelse return false;

    if (info.family == 4) {
        const query = bytesToU32(buf[0..4]);
        var low: usize = 0;
        var high = ranges_v4.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            if (ranges_v4[mid].from <= query) low = mid + 1 else high = mid;
        }
        return low != 0 and query <= ranges_v4[low - 1].to;
    }

    const query_slice = buf[0..16];
    var low: usize = 0;
    var high = ranges_v6.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        if (std.mem.order(u8, &ranges_v6[mid].from, query_slice) != .gt) low = mid + 1 else high = mid;
    }
    return low != 0 and std.mem.order(u8, query_slice, &ranges_v6[low - 1].to) != .gt;
}

fn addrToBytes(addr: dns_resolve.Address, out: *[16]u8) ?struct { family: u8, len: usize } {
    if (addr.family() == socket.AF.INET) {
        const sin: *const socket.sockaddr_in = @ptrCast(@alignCast(addr.sockaddrConst()));
        const ip = @as(*const [4]u8, @ptrCast(&sin.addr)).*;
        @memmove(out[0..4], ip[0..]);
        return .{ .family = 4, .len = 4 };
    }
    if (addr.family() == socket.AF.INET6) {
        const sin6: *const socket.sockaddr_in6 = @ptrCast(@alignCast(addr.sockaddrConst()));
        const ip = sin6.addr;
        @memmove(out[0..16], ip[0..]);
        return .{ .family = 6, .len = 16 };
    }
    return null;
}

fn bytesToU32(bytes: []const u8) u32 {
    return (@as(u32, bytes[0]) << 24) |
        (@as(u32, bytes[1]) << 16) |
        (@as(u32, bytes[2]) << 8) |
        @as(u32, bytes[3]);
}
