// Plain-text IP/CIDR list parser producing merged IPv4/IPv6 address ranges.
const std = @import("std");
const text_validation = @import("text_validation.zig");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const IpPrefix = @import("../../wire/ip_prefix.zig").IpPrefix;
const ipset_builder = @import("../index/ipset_builder.zig");

const SCOPE = "resource.format.addr_list";

/// Parses and directly produces merged IPv4/IPv6 ranges without an intermediate pass.
pub fn parseToSplitAddrRangesWithAllocator(
    temp_allocator: std.mem.Allocator,
    output_allocator: std.mem.Allocator,
    content: []const u8,
) !types.SplitAddrRanges {
    try text_validation.validateNotJsonFormat(SCOPE, "addr_list", "IP/CIDR list (one entry per line)", content);

    var ranges = std.ArrayList(ipset_builder.CidrRange).empty;
    defer ranges.deinit(temp_allocator);

    const estimated = countValidLines(content);
    if (estimated > 0) {
        try ranges.ensureTotalCapacity(temp_allocator, estimated);
    }

    var line_iter = std.mem.splitScalar(u8, content, '\n');
    var line_num: usize = 0;

    while (line_iter.next()) |line_raw| {
        line_num += 1;
        const line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);

        if (line.len == 0) continue;
        if (line[0] == '#') continue;

        const prefix = IpPrefix.parse(line) catch |err| {
            logger.err(SCOPE, "Line {d}: invalid IP/CIDR '{s}': {}", .{ line_num, line, err });
            return error.InvalidFormat;
        };

        const range = ipset_builder.rangeFromPrefix(prefix);
        try ranges.append(temp_allocator, range);
    }

    return try ipset_builder.mergeRangesToSplitAddrRanges(output_allocator, ranges.items);
}

fn countValidLines(content: []const u8) usize {
    var count: usize = 0;
    var line_iter = std.mem.splitScalar(u8, content, '\n');
    while (line_iter.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);
        if (line.len == 0) continue;
        if (line[0] == '#') continue;
        count += 1;
    }
    return count;
}
