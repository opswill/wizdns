// Low-level SRS binary readers for sing_box resource format.

const std = @import("std");
const types = @import("../types.zig");
const srs_matcher = @import("../query/matcher.zig");

pub fn readExact(reader: *std.Io.Reader, buf: []u8) !void {
    var slices = [_][]u8{buf};
    try reader.readVecAll(&slices);
}

pub fn readUvarint(reader: *std.Io.Reader) !u64 {
    var x: u64 = 0;
    var s: u6 = 0;
    while (true) {
        const b = try reader.takeByte();
        // The tenth byte may only contain bit 63 and must terminate.
        if (s == 63 and b > 1) return error.Overflow;
        if (b < 0x80) {
            return x | (@as(u64, b) << s);
        }
        x |= (@as(u64, b & 0x7f) << s);
        s += 7;
    }
}

pub fn readVarbinBytes(allocator: std.mem.Allocator, reader: *std.Io.Reader) ![]u8 {
    const len = try readUvarint(reader);
    const len_usize = try toUsize(len);
    var output = std.Io.Writer.Allocating.init(allocator);
    defer output.deinit();
    reader.streamExact(&output.writer, len_usize) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => return err,
    };
    return output.toOwnedSlice();
}

pub fn skipBytes(reader: *std.Io.Reader, len: usize) !void {
    var remaining = len;
    var buf: [4096]u8 = undefined;
    while (remaining != 0) {
        const take = @min(remaining, buf.len);
        try readExact(reader, buf[0..take]);
        remaining -= take;
    }
}

pub fn skipVarbinBytes(reader: *std.Io.Reader) !void {
    const len = try readUvarint(reader);
    try skipBytes(reader, try toUsize(len));
}

pub fn skipVarbinStringSlice(reader: *std.Io.Reader) !void {
    const len = try readUvarint(reader);
    var i: u64 = 0;
    while (i < len) : (i += 1) {
        try skipVarbinBytes(reader);
    }
}

pub fn skipVarbinU16Slice(reader: *std.Io.Reader) !void {
    const len = try readUvarint(reader);
    const len_usize = try toUsize(len);
    if (len_usize > std.math.maxInt(usize) / @sizeOf(u16)) return error.Overflow;
    try skipBytes(reader, len_usize * @sizeOf(u16));
}

pub fn skipVarbinU8Slice(reader: *std.Io.Reader) !void {
    const len = try readUvarint(reader);
    try skipBytes(reader, try toUsize(len));
}

// Returns owned mutable strings and their owned outer slice.
pub fn readVarbinStringSlice(allocator: std.mem.Allocator, reader: *std.Io.Reader) ![][]u8 {
    const len = try readUvarint(reader);
    const len_usize = try toUsize(len);
    var list = std.ArrayList([]u8).empty;
    errdefer {
        for (list.items) |item| allocator.free(item);
        list.deinit(allocator);
    }
    for (0..len_usize) |_| {
        const item = try readVarbinBytes(allocator, reader);
        errdefer allocator.free(item);
        try list.append(allocator, item);
    }
    return list.toOwnedSlice(allocator);
}

pub fn readVarbinU64Slice(allocator: std.mem.Allocator, reader: *std.Io.Reader) ![]u64 {
    const len = try readUvarint(reader);
    const len_usize = try toUsize(len);
    var list = std.ArrayList(u64).empty;
    errdefer list.deinit(allocator);
    for (0..len_usize) |_| {
        const value = try reader.takeInt(u64, .big);
        try list.append(allocator, value);
    }
    return list.toOwnedSlice(allocator);
}

pub fn skipPrefix(reader: *std.Io.Reader) !void {
    try skipVarbinBytes(reader);
    _ = try reader.takeByte();
}

pub fn readSuccinctSet(allocator: std.mem.Allocator, reader: *std.Io.Reader) !srs_matcher.SuccinctSet {
    _ = try reader.takeByte(); // Reserved
    var set = srs_matcher.SuccinctSet{
        .leaves = &.{},
        .label_bitmap = &.{},
        .labels = &.{},
        .ranks = &[_]i32{},
        .selects = &[_]i32{},
    };
    errdefer set.deinit(allocator);
    set.leaves = try readVarbinU64Slice(allocator, reader);
    set.label_bitmap = try readVarbinU64Slice(allocator, reader);
    set.labels = try readVarbinBytes(allocator, reader);
    try validateSuccinctSet(set);
    try set.init(allocator);
    return set;
}

// LOUDS stores one zero per edge and one terminating one per node.
fn validateSuccinctSet(set: srs_matcher.SuccinctSet) !void {
    const max_index = std.math.maxInt(i32);
    if (set.labels.len > (max_index - 1) / 2) return error.InvalidFormat;
    const nodes = set.labels.len + 1;
    const bits = set.labels.len + nodes;
    if (set.label_bitmap.len != @divCeil(bits, 64) or set.leaves.len != @divCeil(nodes, 64)) {
        return error.InvalidFormat;
    }

    var pending: usize = 1;
    var edges: usize = 0;
    for (0..bits) |i| {
        if (pending == 0) return error.InvalidFormat;
        if ((set.label_bitmap[i >> 6] & (@as(u64, 1) << @intCast(i & 63))) == 0) {
            edges += 1;
            pending += 1;
        } else {
            pending -= 1;
        }
    }
    if (pending != 0 or edges != set.labels.len) return error.InvalidFormat;
}

pub fn skipIPSet(reader: *std.Io.Reader) !void {
    const version = try reader.takeByte();
    if (version != 1) return error.InvalidFormat;
    const length = try reader.takeInt(u64, .big);
    var i: u64 = 0;
    while (i < length) : (i += 1) {
        _ = try readIPSetAddr(reader);
        _ = try readIPSetAddr(reader);
    }
}

pub fn readIPSetToRanges(
    allocator: std.mem.Allocator,
    reader: *std.Io.Reader,
    ranges: *std.ArrayList(types.AddrRange),
) !void {
    const version = try reader.takeByte();
    if (version != 1) return error.InvalidFormat;
    const length = try reader.takeInt(u64, .big);
    var i: u64 = 0;
    while (i < length) : (i += 1) {
        const from = try readIPSetAddr(reader);
        const to = try readIPSetAddr(reader);
        try appendRange(allocator, ranges, from.bytes[0..from.len], to.bytes[0..to.len]);
    }
}

const IPSetAddr = struct {
    bytes: [16]u8,
    len: usize,
};

fn readIPSetAddr(reader: *std.Io.Reader) !IPSetAddr {
    const len = try toUsize(try readUvarint(reader));
    if (len != 4 and len != 16) return error.InvalidFormat;

    var result = IPSetAddr{
        .bytes = @splat(0),
        .len = len,
    };
    try readExact(reader, result.bytes[0..len]);
    return result;
}

fn toUsize(len: u64) !usize {
    return std.math.cast(usize, len) orelse return error.Overflow;
}

fn appendRange(
    allocator: std.mem.Allocator,
    ranges: *std.ArrayList(types.AddrRange),
    from: []const u8,
    to: []const u8,
) !void {
    if (from.len != to.len) return error.InvalidFormat;
    if (from.len != 4 and from.len != 16) return error.InvalidFormat;
    if (std.mem.order(u8, from, to) == .gt) return error.InvalidFormat;

    var range = types.AddrRange{
        .family = if (from.len == 4) 4 else 6,
        .from = @splat(0),
        .to = @splat(0),
    };
    @memmove(range.from[0..from.len], from);
    @memmove(range.to[0..to.len], to);
    try ranges.append(allocator, range);
}
