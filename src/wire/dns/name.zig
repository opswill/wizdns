// DNS name normalization and comparison.

const std = @import("std");

pub const MAX_LABEL_BYTES: usize = 63;
pub const MAX_WIRE_BYTES: usize = 255;
pub const MAX_TEXT_BYTES: usize = 253;
/// Decimal escapes keep dots inside labels distinct from separators.
pub const MAX_PRESENTATION_BYTES = MAX_TEXT_BYTES * 4;

/// Hosts and zone owners use literal labels separated by dots. A label containing
/// a dot has no such representation. Decode backslashes without a second pass.
pub fn literalLabels(domain: []const u8, buf: *[MAX_WIRE_BYTES]u8) ?[]const u8 {
    var i = std.mem.findScalar(u8, domain, '\\') orelse return domain;
    if (i >= buf.len) return null;
    @memcpy(buf[0..i], domain[0..i]);
    var n = i;
    while (i < domain.len) {
        if (n == buf.len) return null;
        if (domain[i] == '\\') {
            if (!std.mem.startsWith(u8, domain[i..], "\\092")) return null;
            i += 3;
            buf[n] = '\\';
        } else buf[n] = domain[i];
        n += 1;
        i += 1;
    }
    return buf[0..n];
}

pub fn encodedWireLength(domain: []const u8) !usize {
    if (domain.len == 0 or std.mem.eql(u8, domain, ".")) return 1;

    const end = if (domain[domain.len - 1] == '.') domain.len - 1 else domain.len;
    const trimmed = domain[0..end];
    if (trimmed.len == 0) return 1;
    if (trimmed[trimmed.len - 1] == '.') return error.InvalidDomainName;

    var len: usize = 1;
    var remaining = trimmed;

    while (remaining.len > 0) {
        const dot_idx = std.mem.findScalar(u8, remaining, '.') orelse remaining.len;
        if (dot_idx == 0) return error.InvalidDomainName;
        if (dot_idx > MAX_LABEL_BYTES) return error.LabelTooLong;
        len = std.math.add(usize, len, 1 + dot_idx) catch return error.NameTooLong;
        if (len > MAX_WIRE_BYTES) return error.NameTooLong;
        if (dot_idx < remaining.len) {
            remaining = remaining[dot_idx + 1 ..];
        } else {
            break;
        }
    }

    return len;
}

pub fn appendWire(list: *std.ArrayList(u8), allocator: std.mem.Allocator, domain: []const u8) !void {
    const wire_len = try encodedWireLength(domain);
    writeLabels(try list.addManyAsSlice(allocator, wire_len), domain);
}

pub fn encodeInto(out: []u8, pos: usize, domain: []const u8) !usize {
    const len = try encodedWireLength(domain);
    if (pos > out.len or len > out.len - pos) return error.BufferOverflow;
    writeLabels(out[pos..][0..len], domain);
    return pos + len;
}

fn writeLabels(out: []u8, domain: []const u8) void {
    var remaining = std.mem.cutSuffix(u8, domain, ".") orelse domain;
    var pos: usize = 0;
    while (remaining.len != 0) {
        const len = std.mem.findScalar(u8, remaining, '.') orelse remaining.len;
        out[pos] = @intCast(len);
        pos += 1;
        @memcpy(out[pos..][0..len], remaining[0..len]);
        pos += len;
        if (len == remaining.len) break;
        remaining = remaining[len + 1 ..];
    }
    out[pos] = 0;
}

pub const NormalizeError = error{BufferTooSmall};

/// Cache and resource keys represent the root as an empty string.
pub fn withoutTrailingDot(domain: []const u8) []const u8 {
    return if (domain.len > 0 and domain[domain.len - 1] == '.') domain[0 .. domain.len - 1] else domain;
}

pub fn normalizeLowerWithoutTrailingDotInto(domain: []const u8, buf: []u8) NormalizeError![]const u8 {
    const trimmed = withoutTrailingDot(domain);
    if (buf.len < trimmed.len) return error.BufferTooSmall;
    return std.ascii.lowerString(buf, trimmed);
}

pub fn normalizeLowerWithoutTrailingDotAlloc(allocator: std.mem.Allocator, domain: []const u8) ![]u8 {
    return std.ascii.allocLowerString(allocator, withoutTrailingDot(domain));
}

pub fn normalizeAbsoluteAlloc(allocator: std.mem.Allocator, name: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, name, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidDomainName;
    _ = try encodedWireLength(trimmed);

    const need_dot = !std.mem.eql(u8, trimmed, ".") and trimmed[trimmed.len - 1] != '.';
    const out = try allocator.alloc(u8, trimmed.len + @intFromBool(need_dot));

    for (trimmed, 0..) |ch, i| {
        out[i] = std.ascii.toLower(ch);
    }

    if (need_dot) {
        out[out.len - 1] = '.';
    }

    return out;
}

pub fn normalizeAbsoluteInto(name: []const u8, buf: []u8) ![]const u8 {
    const trimmed = std.mem.trim(u8, name, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidDomainName;
    _ = try encodedWireLength(trimmed);

    const need_dot = !std.mem.eql(u8, trimmed, ".") and trimmed[trimmed.len - 1] != '.';
    const out_len = trimmed.len + @intFromBool(need_dot);
    if (buf.len < out_len) return error.BufferTooSmall;

    _ = std.ascii.lowerString(buf[0..trimmed.len], trimmed);
    if (need_dot) buf[out_len - 1] = '.';
    return buf[0..out_len];
}

/// Normalizes a relative or absolute zone domain against `origin` into a lowercase absolute domain.
pub fn normalizeWithOriginAlloc(
    allocator: std.mem.Allocator,
    name: []const u8,
    origin: []const u8,
) ![]u8 {
    const actual_name = if (std.mem.eql(u8, name, "@")) origin else name;
    const trimmed = std.mem.trim(u8, actual_name, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidDomainName;

    const lower = try std.ascii.allocLowerString(allocator, trimmed);
    errdefer allocator.free(lower);

    if (lower[lower.len - 1] == '.') {
        _ = try encodedWireLength(lower);
        return lower;
    }

    const trimmed_origin = std.mem.trim(u8, origin, " \t\r\n");
    if (std.mem.eql(u8, trimmed_origin, ".")) {
        const absolute = try allocator.print("{s}.", .{lower});
        errdefer allocator.free(absolute);
        _ = try encodedWireLength(absolute);
        allocator.free(lower);
        return absolute;
    }

    const lower_origin = try std.ascii.allocLowerString(allocator, trimmed_origin);
    defer allocator.free(lower_origin);

    const absolute = if (lower_origin.len > 0 and lower_origin[lower_origin.len - 1] == '.')
        try allocator.print("{s}.{s}", .{ lower, lower_origin })
    else
        try allocator.print("{s}.{s}.", .{ lower, lower_origin });
    errdefer allocator.free(absolute);
    _ = try encodedWireLength(absolute);
    allocator.free(lower);
    return absolute;
}
