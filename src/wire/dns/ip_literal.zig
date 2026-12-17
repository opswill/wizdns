// DNS wire-level IP literal parsing to raw address bytes.

const std = @import("std");

pub const Parsed = union(enum) {
    ip4: [4]u8,
    ip6: [16]u8,
};

pub fn parse(address: []const u8) !Parsed {
    const ip = std.Io.net.IpAddress.parse(address, 0) catch return error.InvalidIpAddress;
    return switch (ip) {
        .ip4 => |a| .{ .ip4 = a.bytes },
        .ip6 => |a| .{ .ip6 = a.bytes },
    };
}

pub fn parseIpv4(address: []const u8) ![4]u8 {
    return switch (try parse(address)) {
        .ip4 => |bytes| bytes,
        .ip6 => error.InvalidIpAddress,
    };
}

pub fn parseIpv6(address: []const u8) ![16]u8 {
    return switch (try parse(address)) {
        .ip4 => error.InvalidIpAddress,
        .ip6 => |bytes| bytes,
    };
}
