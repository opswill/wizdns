// IPSet builder sorting and merging overlapping or adjacent IPv4/IPv6 CIDR ranges.
const std = @import("std");
const types = @import("../types.zig");
const IpPrefix = @import("../../wire/ip_prefix.zig").IpPrefix;

pub const CidrRange = struct {
    family: u8,
    start: u128,
    end: u128,
};

pub fn rangeFromPrefix(prefix: IpPrefix) CidrRange {
    return switch (prefix.network) {
        .ip4 => |bytes| blk: {
            const value = std.mem.readInt(u32, &bytes, .big);
            const shift_amt: u5 = if (prefix.prefix_bits == 0) 0 else @intCast(32 - prefix.prefix_bits);
            const mask: u32 = if (prefix.prefix_bits == 0) 0 else (~@as(u32, 0) << shift_amt);
            const start = value & mask;
            break :blk .{ .family = 4, .start = start, .end = start | ~mask };
        },
        .ip6 => |bytes| blk: {
            const value = std.mem.readInt(u128, &bytes, .big);
            const shift_amt: u7 = if (prefix.prefix_bits == 0) 0 else @intCast(128 - prefix.prefix_bits);
            const mask: u128 = if (prefix.prefix_bits == 0) 0 else (~@as(u128, 0) << shift_amt);
            const start = value & mask;
            break :blk .{ .family = 6, .start = start, .end = start | ~mask };
        },
    };
}

/// Merge overlapping and adjacent ranges after sorting.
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

    // The family sort puts all IPv4 ranges before the first IPv6 range.
    var split: usize = 0;
    while (split < merged.len and merged[split].family == 4) split += 1;

    const v4 = try allocator.alloc(types.AddrRangeV4, split);
    errdefer allocator.free(v4);
    const v6 = try allocator.alloc(types.AddrRangeV6, merged.len - split);
    for (v4, merged[0..split]) |*out, range| {
        out.* = .{ .from = @intCast(range.start), .to = @intCast(range.end) };
    }
    for (v6, merged[split..]) |*out, range| {
        std.mem.writeInt(u128, &out.from, range.start, .big);
        std.mem.writeInt(u128, &out.to, range.end, .big);
    }
    return .{ .v4 = v4, .v6 = v6 };
}

pub inline fn contains(ranges_v4: []const types.AddrRangeV4, ranges_v6: []const types.AddrRangeV6, ip: @import("../../platform/mod.zig").compat.dns_resolve.IpBytes) bool {
    if (ip == .ip4) {
        if (ranges_v4.len == 0) return false;
        const query = std.mem.readInt(u32, &ip.ip4, .big);
        var low: usize = 0;
        var high = ranges_v4.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            if (ranges_v4[mid].from <= query) low = mid + 1 else high = mid;
        }
        return low != 0 and query <= ranges_v4[low - 1].to;
    }

    if (ranges_v6.len == 0) return false;
    const query = std.mem.readInt(u128, &ip.ip6, .big);
    var low: usize = 0;
    var high = ranges_v6.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        if (std.mem.readInt(u128, &ranges_v6[mid].from, .big) <= query) low = mid + 1 else high = mid;
    }
    return low != 0 and query <= std.mem.readInt(u128, &ranges_v6[low - 1].to, .big);
}
