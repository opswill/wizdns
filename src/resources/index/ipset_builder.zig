// IPSet builder sorting and merging overlapping or adjacent IPv4/IPv6 CIDR ranges.
const std = @import("std");
const types = @import("../types.zig");
const IpPrefix = @import("../../wire/ip_prefix.zig").IpPrefix;

pub const CidrRange = struct {
    family: u8,
    start: u128,
    end: u128,
};

fn ip4ToU32(ip: [4]u8) u32 {
    return (@as(u32, ip[0]) << 24) | (@as(u32, ip[1]) << 16) | (@as(u32, ip[2]) << 8) | @as(u32, ip[3]);
}

fn ip6ToU128(ip: [16]u8) u128 {
    var value: u128 = 0;
    for (ip) |b| {
        value = (value << 8) | @as(u128, b);
    }
    return value;
}

fn u128ToBytes(value: u128) [16]u8 {
    var out: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 16) : (i += 1) {
        const shift: u7 = @intCast(8 * (15 - i));
        out[i] = @intCast((value >> shift) & 0xFF);
    }
    return out;
}

pub fn rangeFromPrefix(prefix: IpPrefix) CidrRange {
    return switch (prefix.network) {
        .ip4 => |bytes| blk: {
            const value = ip4ToU32(bytes);
            const shift_amt: u5 = if (prefix.prefix_bits == 0) 0 else @intCast(32 - prefix.prefix_bits);
            const mask: u32 = if (prefix.prefix_bits == 0) 0 else (~@as(u32, 0) << shift_amt);
            const start = value & mask;
            break :blk .{ .family = 4, .start = start, .end = start | ~mask };
        },
        .ip6 => |bytes| blk: {
            const value = ip6ToU128(bytes);
            const shift_amt: u7 = if (prefix.prefix_bits == 0) 0 else @intCast(128 - prefix.prefix_bits);
            const mask: u128 = if (prefix.prefix_bits == 0) 0 else (~@as(u128, 0) << shift_amt);
            const start = value & mask;
            break :blk .{ .family = 6, .start = start, .end = start | ~mask };
        },
    };
}

/// 排序后将重叠或相邻区间压缩到输入切片前部。
fn mergeRangesInPlace(ranges: []CidrRange) []CidrRange {
    if (ranges.len == 0) return ranges;

    std.sort.pdq(CidrRange, ranges, {}, struct {
        fn lessThan(_: void, a: CidrRange, b: CidrRange) bool {
            if (a.family < b.family) return true;
            if (a.family > b.family) return false;
            if (a.start < b.start) return true;
            if (a.start > b.start) return false;
            return a.end < b.end;
        }
    }.lessThan);

    var merged_len: usize = 1;
    for (ranges[1..]) |cur| {
        const last = &ranges[merged_len - 1];
        if (cur.family == last.family and (last.end == std.math.maxInt(u128) or cur.start <= last.end + 1)) {
            if (cur.end > last.end) last.end = cur.end;
        } else {
            ranges[merged_len] = cur;
            merged_len += 1;
        }
    }
    return ranges[0..merged_len];
}

pub fn mergeRangesToSplitAddrRanges(
    allocator: std.mem.Allocator,
    ranges: []CidrRange,
) !types.SplitAddrRanges {
    const merged = mergeRangesInPlace(ranges);

    var v4_count: usize = 0;
    var v6_count: usize = 0;
    for (merged) |range| {
        if (range.family == 4) v4_count += 1 else v6_count += 1;
    }

    const v4 = try allocator.alloc(types.AddrRangeV4, v4_count);
    errdefer allocator.free(v4);
    const v6 = try allocator.alloc(types.AddrRangeV6, v6_count);
    errdefer allocator.free(v6);

    var v4_i: usize = 0;
    var v6_i: usize = 0;
    for (merged) |range| {
        if (range.family == 4) {
            v4[v4_i] = .{
                .from = @intCast(range.start),
                .to = @intCast(range.end),
            };
            v4_i += 1;
        } else {
            v6[v6_i] = .{
                .from = u128ToBytes(range.start),
                .to = u128ToBytes(range.end),
            };
            v6_i += 1;
        }
    }

    return .{ .v4 = v4, .v6 = v6 };
}

pub fn mergeRangesToAddrRanges(
    allocator: std.mem.Allocator,
    ranges: []CidrRange,
) ![]types.AddrRange {
    const merged = mergeRangesInPlace(ranges);

    var result = std.ArrayList(types.AddrRange).empty;
    errdefer result.deinit(allocator);

    for (merged) |range| {
        if (range.family == 4) {
            const start = @as(u32, @intCast(range.start));
            const end = @as(u32, @intCast(range.end));
            try result.append(allocator, .{
                .family = 4,
                .from = .{ @intCast((start >> 24) & 0xFF), @intCast((start >> 16) & 0xFF), @intCast((start >> 8) & 0xFF), @intCast(start & 0xFF), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
                .to = .{ @intCast((end >> 24) & 0xFF), @intCast((end >> 16) & 0xFF), @intCast((end >> 8) & 0xFF), @intCast(end & 0xFF), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            });
        } else {
            try result.append(allocator, .{
                .family = 6,
                .from = u128ToBytes(range.start),
                .to = u128ToBytes(range.end),
            });
        }
    }
    return result.toOwnedSlice(allocator);
}
