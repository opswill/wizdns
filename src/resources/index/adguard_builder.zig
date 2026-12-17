// Builds compact AdGuard matchers compatible with sing-box SRS succinct sets.
const std = @import("std");
const srs_matcher = @import("../query/matcher.zig");
const succinct_builder = @import("succinct_set_builder.zig");

const prefix_label: u8 = '\r';
const root_label: u8 = '\n';
const suffix_label: u8 = '\x08';

fn appendKey(
    allocator: std.mem.Allocator,
    keys: *std.ArrayList([]u8),
    raw: []const u8,
) !void {
    const reversed = try succinct_builder.reverseDomain(allocator, raw);
    errdefer allocator.free(reversed);
    try keys.append(allocator, reversed);
}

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

    var keys = std.ArrayList([]u8).empty;
    errdefer {
        for (keys.items) |item| temp_allocator.free(item);
        keys.deinit(temp_allocator);
    }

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
            try buf.appendSlice(temp_allocator, rule_line);
        } else if (!has_start) {
            try buf.append(temp_allocator, prefix_label);
            try buf.appendSlice(temp_allocator, rule_line);
        } else {
            try buf.appendSlice(temp_allocator, rule_line);
        }

        if (!has_end) {
            if (buf.items.len > 0 and buf.items[buf.items.len - 1] == '.') {
                _ = buf.pop();
            }
            try buf.append(temp_allocator, suffix_label);
        }

        try appendKey(temp_allocator, &keys, buf.items);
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

    return srs_matcher.AdGuardMatcher{ .set = set };
}
