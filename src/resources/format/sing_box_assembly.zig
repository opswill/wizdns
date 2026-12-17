// ResourceData assembly helpers for sing-box resource format.

const std = @import("std");
const types = @import("../types.zig");
const srs_matcher = @import("../query/matcher.zig");

pub fn assembleFromAdguardPolicy(
    allocator: std.mem.Allocator,
    matcher: ?srs_matcher.AdGuardMatcher,
    exclude_matcher: ?srs_matcher.AdGuardMatcher,
    important_matcher: ?srs_matcher.AdGuardMatcher,
    important_exclude_matcher: ?srs_matcher.AdGuardMatcher,
    regex_entries: []types.DomainEntry,
    exclude_regex_entries: []types.DomainEntry,
    important_regex_entries: []types.DomainEntry,
    important_exclude_regex_entries: []types.DomainEntry,
) !types.ResourceData {
    var domain_matchers = std.ArrayList(srs_matcher.DomainMatcher).empty;
    errdefer domain_matchers.deinit(allocator);

    var adguard_matchers = std.ArrayList(srs_matcher.AdGuardMatcher).empty;
    errdefer adguard_matchers.deinit(allocator);
    if (matcher) |m| try adguard_matchers.append(allocator, m);

    var adguard_exclude_matchers = std.ArrayList(srs_matcher.AdGuardMatcher).empty;
    errdefer adguard_exclude_matchers.deinit(allocator);
    if (exclude_matcher) |m| try adguard_exclude_matchers.append(allocator, m);

    var adguard_important_matchers = std.ArrayList(srs_matcher.AdGuardMatcher).empty;
    errdefer adguard_important_matchers.deinit(allocator);
    if (important_matcher) |m| try adguard_important_matchers.append(allocator, m);

    var adguard_important_exclude_matchers = std.ArrayList(srs_matcher.AdGuardMatcher).empty;
    errdefer adguard_important_exclude_matchers.deinit(allocator);
    if (important_exclude_matcher) |m| try adguard_important_exclude_matchers.append(allocator, m);

    const domain_matchers_slice = try domain_matchers.toOwnedSlice(allocator);
    errdefer allocator.free(domain_matchers_slice);
    const adguard_matchers_slice = try adguard_matchers.toOwnedSlice(allocator);
    errdefer allocator.free(adguard_matchers_slice);
    const adguard_exclude_matchers_slice = try adguard_exclude_matchers.toOwnedSlice(allocator);
    errdefer allocator.free(adguard_exclude_matchers_slice);
    const adguard_important_matchers_slice = try adguard_important_matchers.toOwnedSlice(allocator);
    errdefer allocator.free(adguard_important_matchers_slice);
    const adguard_important_exclude_matchers_slice = try adguard_important_exclude_matchers.toOwnedSlice(allocator);
    errdefer allocator.free(adguard_important_exclude_matchers_slice);

    return .{
        .sing_box = .{
            .domain_matchers = domain_matchers_slice,
            .adguard_matchers = adguard_matchers_slice,
            .adguard_exclude_matchers = adguard_exclude_matchers_slice,
            .adguard_important_matchers = adguard_important_matchers_slice,
            .adguard_important_exclude_matchers = adguard_important_exclude_matchers_slice,
            .keyword_entries = &.{},
            .regex_entries = regex_entries,
            .adguard_exclude_regex_entries = exclude_regex_entries,
            .adguard_important_regex_entries = important_regex_entries,
            .adguard_important_exclude_regex_entries = important_exclude_regex_entries,
            .addr_ranges_v4 = &.{},
            .addr_ranges_v6 = &.{},
            .rules = &.{},
            .rule_children = &.{},
            .root_rules = &.{},
            .allocator = allocator,
        },
    };
}

/// Wraps merged IPv4/IPv6 ranges directly into a sing-box ResourceData snapshot.
pub fn compileFromSplitAddrRanges(
    allocator: std.mem.Allocator,
    split_addr_ranges: types.SplitAddrRanges,
) types.ResourceData {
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
            .addr_ranges_v4 = split_addr_ranges.v4,
            .addr_ranges_v6 = split_addr_ranges.v6,
            .rules = &.{},
            .rule_children = &.{},
            .root_rules = &.{},
            .allocator = allocator,
        },
    };
}

pub fn assembleFromParts(
    allocator: std.mem.Allocator,
    domain_matcher: ?srs_matcher.DomainMatcher,
    adguard_matcher: ?srs_matcher.AdGuardMatcher,
    regex_entries: []types.DomainEntry,
) !types.ResourceData {
    var domain_matchers = std.ArrayList(srs_matcher.DomainMatcher).empty;
    errdefer domain_matchers.deinit(allocator);
    if (domain_matcher) |m| try domain_matchers.append(allocator, m);

    var adguard_matchers = std.ArrayList(srs_matcher.AdGuardMatcher).empty;
    errdefer adguard_matchers.deinit(allocator);
    if (adguard_matcher) |m| try adguard_matchers.append(allocator, m);

    const domain_matchers_slice = try domain_matchers.toOwnedSlice(allocator);
    errdefer allocator.free(domain_matchers_slice);
    const adguard_matchers_slice = try adguard_matchers.toOwnedSlice(allocator);
    errdefer allocator.free(adguard_matchers_slice);

    return .{
        .sing_box = .{
            .domain_matchers = domain_matchers_slice,
            .adguard_matchers = adguard_matchers_slice,
            .adguard_exclude_matchers = &.{},
            .adguard_important_matchers = &.{},
            .adguard_important_exclude_matchers = &.{},
            .keyword_entries = &.{},
            .regex_entries = regex_entries,
            .adguard_exclude_regex_entries = &.{},
            .adguard_important_regex_entries = &.{},
            .adguard_important_exclude_regex_entries = &.{},
            .addr_ranges_v4 = &.{},
            .addr_ranges_v6 = &.{},
            .rules = &.{},
            .rule_children = &.{},
            .root_rules = &.{},
            .allocator = allocator,
        },
    };
}
