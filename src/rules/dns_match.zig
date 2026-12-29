// DNS header and EDNS predicates shared by request and response rules.
const std = @import("std");

const types = @import("../config/mod.zig").types;
const packet = @import("../wire/dns/mod.zig");

pub fn isNodataToken(s: []const u8) bool {
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, s, " \t\r\n"), "NODATA");
}

pub fn baseCode(token: []const u8) ?u8 {
    return if (isNodataToken(token)) packet.rcode.NOERROR else packet.rcode.parseBaseCode(token);
}

pub const Rcodes = struct {
    mask: u16 = 0,
    nodata: bool = false,

    pub fn compile(names: []const []const u8) Rcodes {
        var codes: Rcodes = .{};
        for (names) |name| {
            if (isNodataToken(name)) {
                codes.nodata = true;
            } else if (packet.rcode.parseBaseCode(name)) |code| {
                codes.mask |= @as(u16, 1) << @intCast(code);
            }
        }
        return codes;
    }

    pub fn matches(self: Rcodes, header: packet.DnsHeader, response: ?[]const u8, extended: u8) bool {
        if (extended != 0) return false;
        if (self.mask & (@as(u16, 1) << @intCast(header.rcode)) != 0) return true;
        return self.nodata and packet.response_classify.isNoDataPacket(response orelse return false, extended);
    }
};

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
