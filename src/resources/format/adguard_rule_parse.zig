// AdGuard single-line rule parsing helpers.

const std = @import("std");
const dns_name = @import("../../wire/dns/name.zig");

pub const ParsedLine = struct {
    rule_line: []const u8,
    is_regex: bool,
    is_exclude: bool,
    is_important: bool,
};

pub fn parseLine(
    allocator: std.mem.Allocator,
    line_raw: []const u8,
    skipped_modifier: *usize,
    skipped_invalid: *usize,
) !?ParsedLine {
    var line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);
    if (line.len == 0) return null;
    if (line[0] == '!' or line[0] == '#') return null;

    if (parseAdGuardIPCIDRLine(line)) {
        skipped_invalid.* += 1;
        return null;
    }

    if (isDomainName(line)) {
        return .{
            .rule_line = try std.ascii.allocLowerString(allocator, line),
            .is_regex = false,
            .is_exclude = false,
            .is_important = false,
        };
    }

    var is_exclude = false;
    var is_suffix = false;
    var has_start = false;
    var has_end = false;
    var is_regex = false;
    var is_important = false;

    if (std.mem.startsWith(u8, line, "@@")) {
        is_exclude = true;
        line = line[2..];
    }

    // Parse `$modifiers` after the closing `/` for regex rules, or after the first `$` otherwise.
    const modifier_pos: ?usize = if (line.len > 0 and line[0] == '/') blk: {
        const close_slash = std.mem.findScalarLast(u8, line, '/') orelse break :blk null;
        if (close_slash == 0) break :blk null;
        const tail = line[close_slash + 1 ..];
        if (tail.len > 0 and tail[0] == '$') break :blk close_slash + 1;
        break :blk null;
    } else std.mem.findScalar(u8, line, '$');

    if (modifier_pos) |dollar_idx| {
        const params = line[dollar_idx + 1 ..];
        var iter = std.mem.splitScalar(u8, params, ',');
        while (iter.next()) |param| {
            if (param.len == 0) continue;
            var key = param;
            var value: ?[]const u8 = null;
            if (std.mem.findScalar(u8, param, '=')) |eq| {
                key = param[0..eq];
                value = param[eq + 1 ..];
            }
            if (std.mem.eql(u8, key, "important")) {
                is_important = true;
                continue;
            }
            if (std.mem.eql(u8, key, "dnsrewrite")) {
                if (value) |v| {
                    if (isUnspecifiedAddress(v)) {
                        continue;
                    }
                }
            }
            skipped_modifier.* += 1;
            return null;
        }
        line = line[0..dollar_idx];
    }

    var name_buf: [dns_name.MAX_PRESENTATION_BYTES]u8 = undefined;
    if (line.len >= 2 and line[0] == '/' and line[line.len - 1] == '/') {
        line = line[1 .. line.len - 1];
        if (line.len == 0 or ignoreIPCIDRRegexp(line)) {
            skipped_invalid.* += 1;
            return null;
        }
        is_regex = true;
    } else {
        if (line.len > 0 and line[line.len - 1] == '|') {
            line = line[0 .. line.len - 1];
            has_end = true;
        }

        if (std.mem.startsWith(u8, line, "||")) {
            line = line[2..];
            is_suffix = true;
        } else if (std.mem.startsWith(u8, line, "|")) {
            line = line[1..];
            has_start = true;
        }

        if (std.mem.endsWith(u8, line, "^")) {
            line = line[0 .. line.len - 1];
            has_end = true;
        }

        if (std.mem.find(u8, line, "://")) |idx| {
            line = line[idx + 3 ..];
            is_suffix = true;
        }
        if (std.mem.findScalar(u8, line, '/')) |_| {
            skipped_invalid.* += 1;
            return null;
        }
        if (std.mem.findAny(u8, line, "?&")) |_| {
            skipped_invalid.* += 1;
            return null;
        }
        if (std.mem.findAny(u8, line, "[]()!#")) |_| {
            skipped_invalid.* += 1;
            return null;
        }
        if (std.mem.findScalar(u8, line, '~')) |_| {
            skipped_invalid.* += 1;
            return null;
        }
        if (line.len == 0 or parseAdGuardIPCIDRLine(line)) {
            skipped_invalid.* += 1;
            return null;
        }

        if (std.mem.findScalar(u8, line, '\\') != null) {
            // LOUDS reserves '*' for wildcards. Never promote an escaped byte to an operator.
            var i: usize = 0;
            while (i < line.len) {
                const c = line[i];
                i += 1;
                if (c != '\\') continue;
                const literal = dns_name.readEscape(line, &i) catch {
                    skipped_invalid.* += 1;
                    return null;
                };
                if (literal == '*') {
                    skipped_invalid.* += 1;
                    return null;
                }
            }
            const canonical = dns_name.canonicalInto(line, &name_buf) catch {
                skipped_invalid.* += 1;
                return null;
            };
            if (canonical.len == 0 or std.mem.findAny(u8, canonical, "|^/$") != null) {
                skipped_invalid.* += 1;
                return null;
            }
            line = canonical;
        } else {
            var domain_check = line;
            var tmp_buf: [256]u8 = undefined;
            if (line[0] == '.' or line[0] == '-') {
                if (line.len + 1 > tmp_buf.len) {
                    skipped_invalid.* += 1;
                    return null;
                }
                tmp_buf[0] = 'r';
                @memmove(tmp_buf[1 .. line.len + 1], line);
                domain_check = tmp_buf[0 .. line.len + 1];
            }
            var dc_buf: [256]u8 = undefined;
            if (domain_check.len > dc_buf.len) {
                skipped_invalid.* += 1;
                return null;
            }
            for (domain_check, 0..) |c, i| {
                dc_buf[i] = if (c == '*') 'x' else c;
            }
            if (!isDomainName(dc_buf[0..domain_check.len])) {
                skipped_invalid.* += 1;
                return null;
            }
        }
    }

    const rule_line = if (is_regex)
        try allocator.dupe(u8, line)
    else
        try buildRuleLine(allocator, line, is_suffix, has_start, has_end);

    return .{
        .rule_line = rule_line,
        .is_regex = is_regex,
        .is_exclude = is_exclude,
        .is_important = is_important,
    };
}

/// Appends exact-match AdGuard rule lines for a hosts-style entry (`0.0.0.0 a.com b.com`).
/// Returns `true` when the line starts with an unspecified address token.
pub fn parseHostLineDomains(
    allocator: std.mem.Allocator,
    line_raw: []const u8,
    out: *std.ArrayList([]const u8),
) !bool {
    var line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);
    if (std.mem.findScalar(u8, line, '#')) |comment_pos| {
        line = std.mem.trim(u8, line[0..comment_pos], &std.ascii.whitespace);
    }
    var parts = std.mem.tokenizeAny(u8, line, &std.ascii.whitespace);
    const first = parts.next() orelse return false;
    if (!isUnspecifiedAddress(first)) return false;

    var added = false;
    while (parts.next()) |domain| {
        if (!isDomainName(domain) or parseAdGuardIPCIDRLine(domain)) continue;
        const rule_line = try buildRuleLine(allocator, domain, false, true, true);
        errdefer allocator.free(rule_line);
        try out.append(allocator, rule_line);
        added = true;
    }
    return added;
}

fn buildRuleLine(
    allocator: std.mem.Allocator,
    rule_line: []const u8,
    is_suffix: bool,
    has_start: bool,
    has_end: bool,
) ![]const u8 {
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(allocator);

    if (is_suffix) {
        try buf.appendSlice(allocator, "||");
        try buf.appendSlice(allocator, rule_line);
    } else if (has_start) {
        try buf.append(allocator, '|');
        try buf.appendSlice(allocator, rule_line);
    } else {
        try buf.appendSlice(allocator, rule_line);
    }

    if (has_end) {
        try buf.append(allocator, '^');
    }

    _ = std.ascii.lowerString(buf.items, buf.items);
    return buf.toOwnedSlice(allocator);
}

fn isDomainName(name: []const u8) bool {
    if (name.len == 0 or name.len > 255) return false;
    var label_len: usize = 0;
    for (name, 0..) |c, i| {
        if (c == '.') {
            if (label_len == 0 or label_len > 63) return false;
            label_len = 0;
            continue;
        }
        if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
        if (label_len == 0 and c == '-') return false;
        label_len += 1;
        if ((i == name.len - 1 or name[i + 1] == '.') and c == '-') return false;
    }
    if (label_len == 0 or label_len > 63) return false;
    return true;
}

fn isUnspecifiedAddress(addr: []const u8) bool {
    return std.mem.eql(u8, addr, "0.0.0.0") or std.mem.eql(u8, addr, "::") or std.mem.eql(u8, addr, "0:0:0:0:0:0:0:0");
}

fn parseAdGuardIPCIDRLine(line_raw: []const u8) bool {
    var line = line_raw;
    var is_prefix = false;
    if (line.len > 0 and line[line.len - 1] == '.') {
        is_prefix = true;
        line = line[0 .. line.len - 1];
    }
    var parts = std.mem.splitScalar(u8, line, '.');
    var count: usize = 0;
    while (parts.next()) |part| {
        count += 1;
        if (count > 4) return false;
        if (part.len == 0) return false;
        var value: u32 = 0;
        for (part) |c| {
            if (!std.ascii.isDigit(c)) return false;
            value = value * 10 + (c - '0');
            if (value > 255) return false;
        }
    }
    if (count < 4 and !is_prefix) return false;
    return count > 0;
}

fn ignoreIPCIDRRegexp(line_raw: []const u8) bool {
    var line = line_raw;
    if (std.mem.startsWith(u8, line, "(http?:\\/\\/)") and line.len > 12) {
        line = line[12..];
    } else if (std.mem.startsWith(u8, line, "(https?:\\/\\/)") and line.len > 13) {
        line = line[13..];
    } else if (std.mem.startsWith(u8, line, "^") and line.len > 1) {
        line = line[1..];
    }

    // Require at least two dotted numeric octets so domains with a numeric first label are kept.
    const Sep = struct { idx: usize, len: usize };
    var octets: usize = 0;
    while (octets < 4 and line.len > 0) {
        const sep: ?Sep = if (std.mem.find(u8, line, "\\.")) |idx|
            .{ .idx = idx, .len = 2 }
        else if (std.mem.findScalar(u8, line, '.')) |idx|
            .{ .idx = idx, .len = 1 }
        else
            null;

        const part = if (sep) |s| line[0..s.idx] else line;
        if (part.len == 0 or part.len > 3) break;
        var value: u32 = 0;
        for (part) |c| {
            if (!std.ascii.isDigit(c)) return octets >= 2;
            value = value * 10 + (c - '0');
            if (value > 255) return octets >= 2;
        }
        octets += 1;
        if (sep) |s| {
            line = line[s.idx + s.len ..];
        } else {
            break;
        }
    }
    return octets >= 2;
}
