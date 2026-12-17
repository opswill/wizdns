// IP/CIDR parsing and prefix matching shared by configuration and rules.

const std = @import("std");
const ip_literal = @import("dns/ip_literal.zig");
const platform = @import("../platform/mod.zig");

const dns_resolve = platform.compat.dns_resolve;

pub const IpPrefix = struct {
    network: dns_resolve.IpBytes,
    prefix_bits: u8,

    pub fn parse(value: []const u8) !IpPrefix {
        const trimmed = std.mem.trim(u8, value, " \t\r\n");
        if (trimmed.len == 0) return error.InvalidIpAddress;

        const slash = std.mem.findScalar(u8, trimmed, '/');
        const addr_text = if (slash) |idx| std.mem.trim(u8, trimmed[0..idx], " \t\r\n") else trimmed;
        const parsed = ip_literal.parse(addr_text) catch return error.InvalidIpAddress;
        const network: dns_resolve.IpBytes = switch (parsed) {
            .ip4 => |bytes| .{ .ip4 = bytes },
            .ip6 => |bytes| .{ .ip6 = bytes },
        };
        const max_prefix: u8 = switch (network) {
            .ip4 => 32,
            .ip6 => 128,
        };

        const prefix_bits = if (slash) |idx| blk: {
            const prefix_text = std.mem.trim(u8, trimmed[idx + 1 ..], " \t\r\n");
            if (prefix_text.len == 0) return error.InvalidIpAddress;
            for (prefix_text) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidIpAddress;
            const prefix = std.fmt.parseInt(u8, prefix_text, 10) catch return error.InvalidIpAddress;
            if (prefix > max_prefix) return error.InvalidIpAddress;
            break :blk prefix;
        } else max_prefix;

        return .{ .network = network, .prefix_bits = prefix_bits };
    }

    pub fn matches(self: IpPrefix, ip: dns_resolve.IpBytes) bool {
        return switch (ip) {
            .ip4 => |bytes| switch (self.network) {
                .ip4 => |network| bytesMatchPrefix(bytes[0..], network[0..], self.prefix_bits),
                .ip6 => false,
            },
            .ip6 => |bytes| switch (self.network) {
                .ip4 => false,
                .ip6 => |network| bytesMatchPrefix(bytes[0..], network[0..], self.prefix_bits),
            },
        };
    }
};

fn bytesMatchPrefix(ip: []const u8, network: []const u8, prefix_bits: u8) bool {
    if (prefix_bits == 0) return true;
    const full_bytes: usize = prefix_bits / 8;
    const rem_bits: u8 = prefix_bits % 8;

    if (!std.mem.eql(u8, ip[0..full_bytes], network[0..full_bytes])) return false;
    if (rem_bits == 0) return true;

    const mask: u8 = @as(u8, 0xff) << @as(u3, @intCast(8 - rem_bits));
    return (ip[full_bytes] & mask) == (network[full_bytes] & mask);
}
