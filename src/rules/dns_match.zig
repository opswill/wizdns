// DNS header and EDNS predicates shared by request and response rules.
const std = @import("std");

const types = @import("../config/mod.zig").types;
const packet = @import("../wire/dns/mod.zig");

pub fn isNodataToken(s: []const u8) bool {
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, s, " \t\r\n"), "NODATA");
}

pub fn matchRcodeList(rcodes: []const []const u8, header: packet.DnsHeader, response_packet: ?[]const u8, extended_rcode: u8) bool {
    const effective_rcode = (@as(u16, extended_rcode) << 4) | header.rcode;
    for (rcodes) |rcode_str| {
        if (isNodataToken(rcode_str)) {
            const response = response_packet orelse continue;
            if (packet.response_classify.isNoDataPacket(response, extended_rcode)) return true;
            continue;
        }

        const rcode = packet.rcode.parseBaseCode(rcode_str) orelse continue;
        if (rcode == effective_rcode) return true;
    }
    return false;
}

pub fn matchRequestFlags(flags: types.RequestFlags, header: packet.DnsHeader) bool {
    return matchesFlag(flags.tc, header.tc) and
        matchesFlag(flags.rd, header.rd) and
        matchesFlag(flags.ad, header.ad) and
        matchesFlag(flags.cd, header.cd);
}

pub fn matchResponseFlags(flags: types.ResponseFlags, header: packet.DnsHeader) bool {
    return matchesFlag(flags.tc, header.tc) and
        matchesFlag(flags.ra, header.ra) and
        matchesFlag(flags.ad, header.ad) and
        matchesFlag(flags.cd, header.cd);
}

fn matchesFlag(expected: ?bool, actual: u1) bool {
    const value = expected orelse return true;
    return actual == @intFromBool(value);
}

pub fn matchEdnsExists(expected: types.EdnsExists, opt: ?packet.edns.EdnsOpt) bool {
    switch (expected) {
        .present => |present| return (opt != null) == present,
        .fields => |fields| {
            // Even a negative option check requires an OPT record.
            const record = opt orelse return false;
            if (fields.ecs) |ecs| {
                if (packet.edns.hasEdnsOption(&record, .CLIENT_SUBNET) != ecs) return false;
            }
            if (fields.cookie) |cookie| {
                if (packet.edns.hasEdnsOption(&record, .COOKIE) != cookie) return false;
            }
            if (fields.padding) |padding| {
                if (packet.edns.hasEdnsOption(&record, .PADDING) != padding) return false;
            }
            return true;
        },
    }
}
