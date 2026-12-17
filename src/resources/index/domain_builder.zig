// Builds compact domain matchers compatible with sing-box SRS succinct sets.
const std = @import("std");
const srs_matcher = @import("../query/matcher.zig");
const succinct_builder = @import("succinct_set_builder.zig");

const prefix_label: u8 = '\r';
const root_label: u8 = '\n';

fn appendKey(
    allocator: std.mem.Allocator,
    keys: *std.ArrayList([]u8),
    raw: []const u8,
) !void {
    const reversed = try succinct_builder.reverseDomain(allocator, raw);
    errdefer allocator.free(reversed);
    try keys.append(allocator, reversed);
}

/// Builds a domain matcher using a single allocator.
pub fn buildMatcher(
    allocator: std.mem.Allocator,
    domains: []const []const u8,
    suffixes: []const []const u8,
) !?srs_matcher.DomainMatcher {
    return buildMatcherWithAlloc(allocator, allocator, domains, suffixes);
}

/// Builds a domain matcher using `temp_allocator` for scratch keys and `output_allocator` for final storage.
pub fn buildMatcherWithAlloc(
    temp_allocator: std.mem.Allocator,
    output_allocator: std.mem.Allocator,
    domains: []const []const u8,
    suffixes: []const []const u8,
) !?srs_matcher.DomainMatcher {
    if (domains.len == 0 and suffixes.len == 0) return null;

    var keys = std.ArrayList([]u8).empty;
    errdefer {
        for (keys.items) |item| temp_allocator.free(item);
        keys.deinit(temp_allocator);
    }

    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(temp_allocator);

    for (suffixes) |domain| {
        buf.clearRetainingCapacity();
        if (domain.len > 0 and domain[0] == '.') {
            try buf.append(temp_allocator, prefix_label);
            try buf.appendSlice(temp_allocator, domain);
        } else {
            try buf.append(temp_allocator, root_label);
            try buf.appendSlice(temp_allocator, domain);
        }
        try appendKey(temp_allocator, &keys, buf.items);
    }

    for (domains) |domain| {
        try appendKey(temp_allocator, &keys, domain);
    }

    std.sort.pdq([]u8, keys.items, {}, struct {
        fn lessThan(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);

    var unique_len: usize = 0;
    for (keys.items) |item| {
        if (unique_len == 0 or !std.mem.eql(u8, item, keys.items[unique_len - 1])) {
            keys.items[unique_len] = item;
            unique_len += 1;
        } else {
            temp_allocator.free(item);
        }
    }
    keys.items.len = unique_len;

    const set = try succinct_builder.buildFromSortedKeysWithAlloc(temp_allocator, output_allocator, keys.items);
    for (keys.items) |item| temp_allocator.free(item);
    keys.deinit(temp_allocator);

    return srs_matcher.DomainMatcher{ .set = set };
}
