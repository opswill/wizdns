// Builds compact domain matchers compatible with sing-box SRS succinct sets.
const std = @import("std");
const srs_matcher = @import("../query/matcher.zig");
const succinct_builder = @import("succinct_set_builder.zig");

const prefix_label: u8 = '\r';
const root_label: u8 = '\n';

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

    var keys = succinct_builder.Keys{ .allocator = temp_allocator };
    defer keys.deinit();
    try keys.list.ensureTotalCapacityPrecise(temp_allocator, try std.math.add(usize, domains.len, suffixes.len));

    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(temp_allocator);

    for (suffixes) |domain| {
        buf.clearRetainingCapacity();
        const label = if (std.mem.startsWith(u8, domain, ".")) prefix_label else root_label;
        try buf.append(temp_allocator, label);
        try buf.appendSlice(temp_allocator, domain);
        try keys.appendReversed(buf.items);
    }

    for (domains) |domain| {
        try keys.appendReversed(domain);
    }

    return .{ .set = try keys.build(output_allocator) };
}
