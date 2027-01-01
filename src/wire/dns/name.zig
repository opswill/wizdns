// DNS name normalization and comparison.

const std = @import("std");

pub const MAX_LABEL_BYTES: usize = 63;
pub const MAX_WIRE_BYTES: usize = 255;
pub const MAX_TEXT_BYTES: usize = 253;
pub const MAX_PRESENTATION_BYTES = MAX_TEXT_BYTES * 4;

pub inline fn isBoundary(text: []const u8, i: usize) bool {
    return text[i] == '.' and (i == 0 or text[i - 1] != '\\' or evenSlashes(text, i));
}

fn evenSlashes(text: []const u8, end: usize) bool {
    var start = end;
    while (start > 0 and text[start - 1] == '\\') start -= 1;
    return (end - start) % 2 == 0;
}

/// The cursor starts immediately after a backslash.
pub fn readEscape(text: []const u8, cursor: *usize) !u8 {
    const i = cursor.*;
    if (i >= text.len) return error.InvalidDomainName;
    const ch = text[i];
    if (!std.ascii.isDigit(ch)) {
        cursor.* = i + 1;
        return ch;
    }
    if (text.len - i < 3 or !std.ascii.isDigit(text[i + 1]) or !std.ascii.isDigit(text[i + 2])) return error.InvalidDomainName;
    const byte = @as(u16, ch - '0') * 100 + (text[i + 1] - '0') * 10 + (text[i + 2] - '0');
    if (byte > 255) return error.InvalidDomainName;
    cursor.* = i + 3;
    return @intCast(byte);
}

fn parse(domain: []const u8, out: *[MAX_WIRE_BYTES]u8) !usize {
    var pos: usize = 0;
    var i: usize = 0;
    if (std.mem.eql(u8, domain, ".")) {
        out[0] = 0;
        return 1;
    }
    while (i < domain.len) {
        const start = pos;
        pos += 1;
        while (i < domain.len and domain[i] != '.') {
            var ch = domain[i];
            i += 1;
            if (ch == '\\') ch = try readEscape(domain, &i);
            if (pos - start > MAX_LABEL_BYTES) return error.LabelTooLong;
            if (pos >= MAX_WIRE_BYTES - 1) return error.NameTooLong;
            out[pos] = ch;
            pos += 1;
        }
        if (pos == start + 1) return error.InvalidDomainName;
        out[start] = @intCast(pos - start - 1);
        if (i < domain.len) i += 1;
    }
    out[pos] = 0;
    return pos + 1;
}

pub fn encodedWireLength(domain: []const u8) !usize {
    var wire: [MAX_WIRE_BYTES]u8 = undefined;
    return parse(domain, &wire);
}

pub fn appendWire(list: *std.ArrayList(u8), allocator: std.mem.Allocator, domain: []const u8) !void {
    var wire: [MAX_WIRE_BYTES]u8 = undefined;
    try list.appendSlice(allocator, wire[0..try parse(domain, &wire)]);
}

pub fn encodeInto(out: []u8, pos: usize, domain: []const u8) !usize {
    var wire: [MAX_WIRE_BYTES]u8 = undefined;
    const len = try parse(domain, &wire);
    if (pos > out.len or len > out.len - pos) return error.BufferOverflow;
    @memcpy(out[pos..][0..len], wire[0..len]);
    return pos + len;
}

pub fn writeLabel(out: []u8, label: []const u8) !usize {
    if (out.len < label.len) return error.NameTooLong;
    // Reserve one byte per input octet up front. Only escapes need more space.
    var spare = out.len - label.len;
    var n: usize = 0;
    for (label) |ch| switch (ch) {
        '.', '\\', '"', '\'', ' ', '@', ';', '(', ')' => {
            if (spare < 1) return error.NameTooLong;
            spare -= 1;
            out[n..][0..2].* = .{ '\\', ch };
            n += 2;
        },
        0...31, 127...255 => {
            if (spare < 3) return error.NameTooLong;
            spare -= 3;
            out[n..][0..4].* = .{ '\\', '0' + ch / 100, '0' + ch / 10 % 10, '0' + ch % 10 };
            n += 4;
        },
        else => {
            out[n] = ch;
            n += 1;
        },
    };
    return n;
}

pub fn canonicalInto(domain: []const u8, buf: []u8) ![]const u8 {
    var wire: [MAX_WIRE_BYTES]u8 = undefined;
    _ = try parse(domain, &wire);
    var i: usize = 0;
    var n: usize = 0;
    while (wire[i] != 0) {
        if (n != 0) {
            if (n == buf.len) return error.BufferTooSmall;
            buf[n] = '.';
            n += 1;
        }
        const len = wire[i];
        i += 1;
        n += writeLabel(buf[n..], wire[i..][0..len]) catch return error.BufferTooSmall;
        i += len;
    }
    return buf[0..n];
}

pub fn hasUpperAscii(value: []const u8) bool {
    if (value.len < 8) {
        for (value) |ch| if (std.ascii.isUpper(ch)) return true;
        return false;
    }
    if (value.len <= 16) return upperEnds(8, value);

    var tail = value;
    while (tail.len > 32) {
        const Bytes = @Vector(16, u8);
        const bytes: Bytes = tail[0..16].*;
        if (@reduce(.Or, (bytes -% @as(Bytes, @splat('A'))) < @as(Bytes, @splat(26)))) return true;
        tail = tail[16..];
    }
    return upperEnds(16, tail);
}

// The first and last blocks cover the slice and may overlap. Check both in parallel.
inline fn upperEnds(comptime width: usize, value: []const u8) bool {
    const Bytes = @Vector(width, u8);
    const first: Bytes = value[0..width].*;
    const last: Bytes = value[value.len - width ..][0..width].*;
    const base: Bytes = @splat('A');
    return @reduce(.Or, @min(first -% base, last -% base) < @as(Bytes, @splat(26)));
}

pub const NormalizeError = error{BufferTooSmall};

/// Text resource keys represent the root as an empty string.
pub fn withoutTrailingDot(domain: []const u8) []const u8 {
    return if (domain.len > 0 and isBoundary(domain, domain.len - 1)) domain[0 .. domain.len - 1] else domain;
}

pub fn normalizeLowerWithoutTrailingDotInto(domain: []const u8, buf: []u8) NormalizeError![]const u8 {
    const trimmed = withoutTrailingDot(domain);
    if (buf.len < trimmed.len) return error.BufferTooSmall;
    return if (hasUpperAscii(trimmed)) std.ascii.lowerString(buf, trimmed) else trimmed;
}

pub fn normalizeAbsoluteAlloc(allocator: std.mem.Allocator, name: []const u8) ![]u8 {
    var buf: [MAX_PRESENTATION_BYTES + 1]u8 = undefined;
    return allocator.dupe(u8, try normalizeAbsoluteInto(name, &buf));
}

pub fn normalizeAbsoluteInto(name: []const u8, buf: []u8) ![]const u8 {
    if (name.len == 0) return error.InvalidDomainName;
    const n = (try canonicalInto(name, buf)).len;
    if (n == buf.len) return error.BufferTooSmall;
    for (buf[0..n]) |*ch| ch.* = std.ascii.toLower(ch.*);
    buf[n] = '.';
    return buf[0 .. n + 1];
}

pub fn normalizeWithOriginAlloc(allocator: std.mem.Allocator, name: []const u8, origin: []const u8) ![]u8 {
    if (std.mem.eql(u8, name, "@")) return normalizeAbsoluteAlloc(allocator, origin);
    if (name.len == 0) return error.InvalidDomainName;
    // A trailing escape must never consume the separator added before the origin.
    if (name[name.len - 1] == '\\' and !evenSlashes(name, name.len)) return error.InvalidDomainName;
    if (isBoundary(name, name.len - 1) or std.mem.eql(u8, origin, ".")) return normalizeAbsoluteAlloc(allocator, name);
    var buf: [MAX_PRESENTATION_BYTES + 1]u8 = undefined;
    const joined = std.fmt.bufPrint(&buf, "{s}.{s}", .{ name, origin }) catch return error.NameTooLong;
    return normalizeAbsoluteAlloc(allocator, joined);
}
