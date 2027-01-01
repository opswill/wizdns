// Builds compact AdGuard matchers compatible with sing-box SRS succinct sets.
const std = @import("std");
const srs_matcher = @import("../query/matcher.zig");
const succinct_builder = @import("succinct_set_builder.zig");

const prefix_label: u8 = '\r';
const root_label: u8 = '\n';
const suffix_label: u8 = '\x08';

/// Builds an AdGuard matcher using a single allocator.
pub fn buildMatcher(
    allocator: std.mem.Allocator,
    rule_lines: []const []const u8,
) !?srs_matcher.AdGuardMatcher {
    return buildMatcherWithAlloc(allocator, allocator, rule_lines);
}

/// Builds an AdGuard matcher using `temp_allocator` for scratch keys and `output_allocator` for final storage.
pub fn buildMatcherWithAlloc(
    temp_allocator: std.mem.Allocator,
    output_allocator: std.mem.Allocator,
    rule_lines: []const []const u8,
) !?srs_matcher.AdGuardMatcher {
    if (rule_lines.len == 0) return null;

    var keys = succinct_builder.Keys{ .allocator = temp_allocator };
    defer keys.deinit();
    try keys.list.ensureTotalCapacityPrecise(temp_allocator, rule_lines.len);

    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(temp_allocator);

    for (rule_lines) |rule_line_raw| {
        var rule_line = rule_line_raw;
        var is_suffix = false;
        var has_start = false;
        var has_end = false;

        if (std.mem.startsWith(u8, rule_line, "||")) {
            rule_line = rule_line[2..];
            is_suffix = true;
        } else if (std.mem.startsWith(u8, rule_line, "|")) {
            rule_line = rule_line[1..];
            has_start = true;
        }

        if (std.mem.endsWith(u8, rule_line, "^")) {
            rule_line = rule_line[0 .. rule_line.len - 1];
            has_end = true;
        }

        buf.clearRetainingCapacity();

        if (is_suffix) {
            try buf.append(temp_allocator, root_label);
        } else if (!has_start) {
            try buf.append(temp_allocator, prefix_label);
        }
        try buf.appendSlice(temp_allocator, rule_line);

        if (!has_end) {
            if (buf.items.len > 0 and @import("../../wire/dns/name.zig").isBoundary(buf.items, buf.items.len - 1)) {
                _ = buf.pop();
            }
            try buf.append(temp_allocator, suffix_label);
        }

        try keys.appendReversed(buf.items);
    }

    return .{ .set = try keys.build(output_allocator) };
}
