// transport/socks5/address.zig - shared SOCKS5 address, auth and handshake helpers.

const std = @import("std");
const platform = @import("../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;

/// SOCKS5 control-plane hostname resolver supplied by bootstrap-aware callers.
pub const ProxyAddressResolver = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        resolve: *const fn (ptr: *anyopaque, hostname: []const u8, port: u16, allocator: std.mem.Allocator) anyerror!dns_resolve.Address,
    };

    pub fn resolve(self: ProxyAddressResolver, hostname: []const u8, port: u16, allocator: std.mem.Allocator) !dns_resolve.Address {
        return self.vtable.resolve(self.ptr, hostname, port, allocator);
    }
};

/// SOCKS5 proxy configuration.
pub const ProxyConfig = struct {
    address: []const u8,
    port: u16,
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
    resolver: ?ProxyAddressResolver = null,
};

pub const SOCKS5_VER: u8 = 0x05;

pub const AUTH_NO_AUTH: u8 = 0x00;
pub const AUTH_USER_PASS: u8 = 0x02;
pub const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
pub const AUTH_REQUEST_MAX: usize = 3 + 255 + 255;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const UDP_HEADER_FIXED: usize = 3;
pub const MAX_SOCKS5_UDP_PAYLOAD: usize = 65535;
pub const SOCKS5_UDP_HEADER_MAX: usize = 3 + 1 + 16 + 2;
pub const SOCKS5_UDP_PACKET_CAPACITY: usize = SOCKS5_UDP_HEADER_MAX + MAX_SOCKS5_UDP_PAYLOAD;

pub fn resolveProxyAddress(allocator: std.mem.Allocator, proxy: ProxyConfig) !dns_resolve.Address {
    if (dns_resolve.isIpAddress(proxy.address)) {
        return dns_resolve.parseIpLiteral(proxy.address, proxy.port);
    }
    if (proxy.resolver) |resolver| {
        return resolver.resolve(proxy.address, proxy.port, allocator);
    }
    return dns_resolve.resolveAddressBlocking(proxy.address, proxy.port);
}

pub fn buildMethodRequest(proxy: ProxyConfig, buf: []u8) ![]const u8 {
    const has_username = proxy.username != null;
    const has_password = proxy.password != null;
    if (has_username != has_password) return error.InvalidProxyAuthConfig;

    const len: usize = if (has_username) 4 else 3;
    if (buf.len < len) return error.BufferTooSmall;
    buf[0] = SOCKS5_VER;
    buf[1] = if (has_username) 2 else 1;
    buf[2] = AUTH_NO_AUTH;
    if (has_username) buf[3] = AUTH_USER_PASS;
    return buf[0..len];
}

pub fn buildAuthRequest(proxy: ProxyConfig, buf: []u8) ![]const u8 {
    const username = proxy.username orelse return error.Socks5AuthRequired;
    const password = proxy.password orelse return error.Socks5AuthRequired;
    if (username.len == 0 or password.len == 0) return error.InvalidProxyAuthConfig;
    if (username.len > 255 or password.len > 255) return error.Socks5CredentialTooLong;
    if (buf.len < 3 + username.len + password.len) return error.BufferTooSmall;

    var off: usize = 0;
    buf[off] = 0x01;
    off += 1;
    buf[off] = @intCast(username.len);
    off += 1;
    @memcpy(buf[off .. off + username.len], username);
    off += username.len;
    buf[off] = @intCast(password.len);
    off += 1;
    @memcpy(buf[off .. off + password.len], password);
    off += password.len;
    return buf[0..off];
}

pub const sendAll = compat_net.sendAll;
pub const recvExact = compat_net.recvExact;

pub fn addrToAtypAndBytes(addr: dns_resolve.Address, out: []u8) !struct { atyp: u8, addr_len: usize } {
    return switch (try addr.getIpBytes()) {
        .ip4 => |bytes| blk: {
            if (out.len < 4) return error.BufferTooSmall;
            @memcpy(out[0..4], &bytes);
            break :blk .{ .atyp = ATYP_IPV4, .addr_len = 4 };
        },
        .ip6 => |bytes| blk: {
            if (out.len < 16) return error.BufferTooSmall;
            @memcpy(out[0..16], &bytes);
            break :blk .{ .atyp = ATYP_IPV6, .addr_len = 16 };
        },
    };
}

pub fn udpHeaderMatchesTarget(target: dns_resolve.Address, atyp: u8, header: []const u8) bool {
    const target_port = target.getPort();
    if (atyp == ATYP_IPV4) {
        if (header.len < 6) return false;

        const ip = target.getIpBytes() catch return false;
        const bytes = switch (ip) {
            .ip4 => |bytes| bytes,
            else => return false,
        };
        if (!std.mem.eql(u8, header[0..4], &bytes)) return false;

        const port = std.mem.readInt(u16, header[4..6], .big);
        return port == target_port;
    }

    if (atyp == ATYP_IPV6) {
        if (header.len < 18) return false;

        const ip = target.getIpBytes() catch return false;
        const bytes = switch (ip) {
            .ip6 => |bytes| bytes,
            else => return false,
        };
        if (!std.mem.eql(u8, header[0..16], &bytes)) return false;

        const port = std.mem.readInt(u16, header[16..18], .big);
        return port == target_port;
    }

    return false;
}

/// Validate a command reply header and return its supported address type.
pub fn parseReplyHeader(header: *const [4]u8) !u8 {
    if (header[0] != SOCKS5_VER) return error.InvalidSocks5Version;
    if (header[1] != 0) return error.Socks5CommandFailed;
    if (header[2] != 0) return error.InvalidSocks5Reply;
    return switch (header[3]) {
        ATYP_IPV4, ATYP_IPV6, ATYP_DOMAIN => header[3],
        else => error.UnsupportedSocks5Atyp,
    };
}

pub fn readReplyAndDiscardBound(fd: compat_socket.socket_t, deadline_ns: ?u64) !void {
    var h: [4]u8 = undefined;
    try recvExact(fd, &h, deadline_ns);

    const atyp = try parseReplyHeader(&h);
    const addr_len: usize = switch (atyp) {
        ATYP_IPV4 => 4,
        ATYP_DOMAIN => blk: {
            var len_buf: [1]u8 = undefined;
            try recvExact(fd, &len_buf, deadline_ns);
            if (len_buf[0] == 0) return error.InvalidHostName;
            break :blk @as(usize, len_buf[0]);
        },
        ATYP_IPV6 => 16,
        else => return error.UnsupportedSocks5Atyp,
    };

    var discard: [257]u8 = undefined;
    try recvExact(fd, discard[0 .. addr_len + 2], deadline_ns);
}

fn authIfNeeded(fd: compat_socket.socket_t, proxy: ProxyConfig, deadline_ns: ?u64, method: u8) !void {
    if (method == AUTH_NO_AUTH) return;
    if (method != AUTH_USER_PASS) return error.UnsupportedSocks5AuthMethod;

    var req: [AUTH_REQUEST_MAX]u8 = undefined;
    try sendAll(fd, try buildAuthRequest(proxy, &req), deadline_ns);

    var resp: [2]u8 = undefined;
    try recvExact(fd, &resp, deadline_ns);
    if (resp[0] != 0x01 or resp[1] != 0x00) return error.Socks5AuthFailed;
}

pub fn handshake(fd: compat_socket.socket_t, proxy: ProxyConfig, deadline_ns: ?u64) !void {
    var req: [4]u8 = undefined;
    try sendAll(fd, try buildMethodRequest(proxy, &req), deadline_ns);

    var sel: [2]u8 = undefined;
    try recvExact(fd, &sel, deadline_ns);
    if (sel[0] != SOCKS5_VER) return error.InvalidSocks5Version;
    if (sel[1] == AUTH_NO_ACCEPTABLE) return error.NoAcceptableSocks5AuthMethod;

    try authIfNeeded(fd, proxy, deadline_ns, sel[1]);
}

pub fn buildCommandRequestForIp(buf: []u8, command: u8, target: dns_resolve.Address) ![]const u8 {
    var addr_buf: [16]u8 = undefined;
    const target_addr = try addrToAtypAndBytes(target, &addr_buf);
    const target_port_be = try target.getPortNetworkBytes();
    if (buf.len < 4 + target_addr.addr_len + 2) return error.BufferTooSmall;

    var off: usize = 0;
    buf[off] = SOCKS5_VER;
    off += 1;
    buf[off] = command;
    off += 1;
    buf[off] = 0x00;
    off += 1;
    buf[off] = target_addr.atyp;
    off += 1;
    @memcpy(buf[off .. off + target_addr.addr_len], addr_buf[0..target_addr.addr_len]);
    off += target_addr.addr_len;
    @memcpy(buf[off .. off + 2], &target_port_be);
    off += 2;
    return buf[0..off];
}
