// EDNS option types and client subnet encoding.
const std = @import("std");
const ip_literal = @import("../ip_literal.zig");

pub const OptionCode = enum(u16) {
    LLQ = 1, // Long-Lived Queries
    UL = 2, // Update Lease
    NSID = 3, // Name Server Identifier
    DAU = 5, // DNSSEC Algorithm Understood
    DHU = 6, // DS Hash Understood
    N3U = 7, // NSEC3 Hash Understood
    CLIENT_SUBNET = 8, // Client Subnet (ECS)
    EXPIRE = 9, // EDNS Expire
    COOKIE = 10, // DNS Cookie
    TCP_KEEPALIVE = 11, // TCP Keepalive
    PADDING = 12, // EDNS Padding
    CHAIN = 13, // EDNS Chain Query
    KEY_TAG = 14, // EDNS Key Tag
    EXTENDED_DNS_ERROR = 15, // Extended DNS Error
    CLIENT_TAG = 16, // Client Tag
    SERVER_TAG = 17, // Server Tag
    _,

    pub fn fromU16(value: u16) OptionCode {
        return @fromBackingInt(@intCast(value));
    }

    pub fn toU16(self: OptionCode) u16 {
        return @backingInt(self);
    }
};

pub const Presence = packed struct(u8) {
    ecs: bool = false,
    cookie: bool = false,
    padding: bool = false,
    reserved: u5 = 0,

    pub fn note(self: *Presence, code: OptionCode) void {
        switch (code) {
            .CLIENT_SUBNET => self.ecs = true,
            .COOKIE => self.cookie = true,
            .PADDING => self.padding = true,
            else => {},
        }
    }
};

pub const EdnsOpt = struct {
    /// Validated, borrowed option bytes for allocation-free matching and lazy edits.
    raw_options: []const u8 = &.{},
    presence: Presence = .{},
    udp_size: u16,
    extended_rcode: u8,
    version: u8,
    dnssec_ok: bool,
    z: u15,
    options: []EdnsOption,

    /// Free the parsed list only. Option payloads borrow the original packet.
    pub fn deinitView(self: *const EdnsOpt, allocator: std.mem.Allocator) void {
        allocator.free(self.options);
    }

    /// Release the owned option list and its payloads.
    pub fn deinitOwned(self: *const EdnsOpt, allocator: std.mem.Allocator) void {
        for (self.options) |opt| {
            allocator.free(opt.data);
        }
        allocator.free(self.options);
    }
};

pub const EdnsOption = struct {
    code: OptionCode,
    data: []const u8,
};

pub const EcsOption = struct {
    /// IPv4 uses 1 and IPv6 uses 2.
    family: u16,
    source_prefix_length: u8,
    scope_prefix_length: u8,
    address: []const u8,

    pub fn parse(data: []const u8) !EcsOption {
        if (data.len < 4) return error.InvalidEcsData;

        const family = std.mem.readInt(u16, data[0..2], .big);
        const source_prefix = data[2];
        const scope_prefix = data[3];

        const max_prefix: u8 = switch (family) {
            1 => 32,
            2 => 128,
            else => return error.InvalidAddressFamily,
        };
        if (source_prefix > max_prefix or scope_prefix > max_prefix) return error.InvalidPrefixLength;

        const addr_bytes = prefixByteLength(source_prefix);

        if (data.len < 4 + addr_bytes) return error.TruncatedEcsData;
        if (data.len != 4 + addr_bytes) return error.InvalidEcsData;

        return EcsOption{
            .family = family,
            .source_prefix_length = source_prefix,
            .scope_prefix_length = scope_prefix,
            .address = data[4 .. 4 + addr_bytes],
        };
    }

    pub fn serialize(self: EcsOption, allocator: std.mem.Allocator) ![]u8 {
        const addr_len = self.address.len;
        var buf = try allocator.alloc(u8, 4 + addr_len);

        std.mem.writeInt(u16, buf[0..2], self.family, .big);
        buf[2] = self.source_prefix_length;
        buf[3] = self.scope_prefix_length;
        @memcpy(buf[4 .. 4 + addr_len], self.address);

        return buf;
    }

    pub fn fromCidr(cidr: []const u8, allocator: std.mem.Allocator) !EcsOption {
        const slash_pos = std.mem.find(u8, cidr, "/") orelse return error.MissingPrefixLength;

        const ip_str = cidr[0..slash_pos];
        const prefix_str = cidr[slash_pos + 1 ..];
        if (prefix_str.len == 0) return error.InvalidPrefixLength;
        for (prefix_str) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidPrefixLength;

        const prefix_length = std.fmt.parseInt(u8, prefix_str, 10) catch return error.InvalidPrefixLength;

        if (std.mem.find(u8, ip_str, ":") != null) {
            // IPv6
            if (prefix_length > 128) return error.InvalidPrefixLength;

            const parsed_ip = ip_literal.parseIpv6(ip_str) catch return error.InvalidIpAddress;
            const addr_bytes_all = parsed_ip[0..];

            const addr_bytes = prefixByteLength(prefix_length);
            const owned_addr = try allocator.dupe(u8, addr_bytes_all[0..addr_bytes]);
            maskTrailingPrefixBits(owned_addr, prefix_length);

            return EcsOption{
                .family = 2,
                .source_prefix_length = prefix_length,
                .scope_prefix_length = 0,
                .address = owned_addr,
            };
        } else {
            // IPv4
            if (prefix_length > 32) return error.InvalidPrefixLength;

            const parsed_ip = ip_literal.parseIpv4(ip_str) catch return error.InvalidIpAddress;
            const addr_bytes_all = parsed_ip[0..];

            const addr_bytes = prefixByteLength(prefix_length);
            const owned_addr = try allocator.dupe(u8, addr_bytes_all[0..addr_bytes]);
            maskTrailingPrefixBits(owned_addr, prefix_length);

            return EcsOption{
                .family = 1,
                .source_prefix_length = prefix_length,
                .scope_prefix_length = 0,
                .address = owned_addr,
            };
        }
    }

    fn maskTrailingPrefixBits(address: []u8, prefix_length: u8) void {
        const rem_bits = prefix_length % 8;
        if (address.len == 0 or rem_bits == 0) return;

        // Clear host bits in the last partial prefix byte.
        const host_bits: u3 = @intCast(8 - rem_bits);
        const mask: u8 = @as(u8, 0xff) << host_bits;
        address[address.len - 1] &= mask;
    }
};

fn prefixByteLength(prefix_length: u8) usize {
    return @divCeil(@as(usize, prefix_length), 8);
}
