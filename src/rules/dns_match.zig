// rules/dns_match.zig - DNS header predicates used by rule matching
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
    if (flags.tc) |expected_tc| {
        if (header.tc != @as(u1, if (expected_tc) 1 else 0)) return false;
    }
    if (flags.rd) |expected_rd| {
        if (header.rd != @as(u1, if (expected_rd) 1 else 0)) return false;
    }
    if (flags.ad) |expected_ad| {
        if (header.ad != @as(u1, if (expected_ad) 1 else 0)) return false;
    }
    if (flags.cd) |expected_cd| {
        if (header.cd != @as(u1, if (expected_cd) 1 else 0)) return false;
    }
    return true;
}

pub fn matchResponseFlags(flags: types.ResponseFlags, header: packet.DnsHeader) bool {
    if (flags.tc) |expected_tc| {
        if (header.tc != @as(u1, if (expected_tc) 1 else 0)) return false;
    }
    if (flags.ra) |expected_ra| {
        if (header.ra != @as(u1, if (expected_ra) 1 else 0)) return false;
    }
    if (flags.ad) |expected_ad| {
        if (header.ad != @as(u1, if (expected_ad) 1 else 0)) return false;
    }
    if (flags.cd) |expected_cd| {
        if (header.cd != @as(u1, if (expected_cd) 1 else 0)) return false;
    }
    return true;
}
