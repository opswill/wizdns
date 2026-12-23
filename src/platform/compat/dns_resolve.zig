// IP address construction, formatting and blocking system hostname resolution.

const std = @import("std");
const builtin = @import("builtin");
const socket = @import("socket.zig");
const wsa = @import("winsock.zig");

pub const IpBytes = union(enum) {
    ip4: [4]u8,
    ip6: [16]u8,
};

pub const Address = struct {
    storage: socket.sockaddr_storage,
    len: socket.socklen_t,

    pub fn fromSocket(fd: socket.socket_t) !Address {
        var address: Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
        try socket.getsockname(fd, address.sockaddrMut(), &address.len);
        return address;
    }

    pub fn family(self: *const Address) u32 {
        const sa: *const socket.sockaddr = @ptrCast(&self.storage);
        return @as(u32, @intCast(sa.family));
    }

    pub fn sockaddrConst(self: *const Address) *const socket.sockaddr {
        return @ptrCast(&self.storage);
    }

    pub fn sockaddrMut(self: *Address) *socket.sockaddr {
        return @ptrCast(&self.storage);
    }

    pub fn getOsSockLen(self: *const Address) socket.socklen_t {
        return self.len;
    }

    pub fn fromSockaddrStorage(storage: socket.sockaddr_storage, len: socket.socklen_t) Address {
        return .{ .storage = storage, .len = len };
    }

    pub fn wildcardForFamily(addr_family: u32) !Address {
        return switch (addr_family) {
            socket.AF.INET => initIp4(.{ 0, 0, 0, 0 }, 0),
            socket.AF.INET6 => initIp6(.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 0, 0, 0),
            else => error.UnsupportedAddressFamily,
        };
    }

    pub fn normalizedSockLenForFamily(addr_family: u32) !socket.socklen_t {
        return switch (addr_family) {
            socket.AF.INET => @sizeOf(socket.sockaddr_in),
            socket.AF.INET6 => @sizeOf(socket.sockaddr_in6),
            else => error.UnsupportedAddressFamily,
        };
    }

    pub fn getPort(self: *const Address) u16 {
        return std.mem.bigToNative(u16, self.networkPort() catch return 0);
    }

    pub fn getPortNetworkBytes(self: *const Address) ![2]u8 {
        return @bitCast(try self.networkPort());
    }

    fn networkPort(self: *const Address) !u16 {
        switch (self.family()) {
            socket.AF.INET => {
                const sin: *const socket.sockaddr_in = @ptrCast(@alignCast(self.sockaddrConst()));
                return sin.port;
            },
            socket.AF.INET6 => {
                const sin6: *const socket.sockaddr_in6 = @ptrCast(@alignCast(self.sockaddrConst()));
                return sin6.port;
            },
            else => return error.UnsupportedAddressFamily,
        }
    }

    pub fn setPort(self: *Address, port: u16) !void {
        const fam = self.family();
        if (fam == socket.AF.INET) {
            const sin: *socket.sockaddr_in = @ptrCast(@alignCast(self.sockaddrMut()));
            sin.port = std.mem.nativeToBig(u16, port);
            return;
        }
        if (fam == socket.AF.INET6) {
            const sin6: *socket.sockaddr_in6 = @ptrCast(@alignCast(self.sockaddrMut()));
            sin6.port = std.mem.nativeToBig(u16, port);
            return;
        }
        return error.UnsupportedAddressFamily;
    }

    pub fn getIpBytes(self: *const Address) !IpBytes {
        const fam = self.family();
        if (fam == socket.AF.INET) {
            const sin: *const socket.sockaddr_in = @ptrCast(@alignCast(self.sockaddrConst()));
            const addr_ptr: *const [4]u8 = @ptrCast(&sin.addr);
            return .{ .ip4 = addr_ptr.* };
        }
        if (fam == socket.AF.INET6) {
            const sin6: *const socket.sockaddr_in6 = @ptrCast(@alignCast(self.sockaddrConst()));
            return .{ .ip6 = sin6.addr };
        }
        return error.UnsupportedAddressFamily;
    }

    pub fn isUnspecified(self: *const Address) bool {
        const ip = self.getIpBytes() catch return false;
        return switch (ip) {
            .ip4 => |bytes| std.mem.allEqual(u8, &bytes, 0),
            .ip6 => |bytes| std.mem.allEqual(u8, &bytes, 0),
        };
    }
};

pub const address_text_max_len: usize = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535".len;

pub fn writeAddress(addr: *const Address, writer: anytype) @TypeOf(writer.*).Error!void {
    const fam = addr.family();
    if (fam == socket.AF.INET) {
        const sin: *const socket.sockaddr_in = @ptrCast(@alignCast(addr.sockaddrConst()));
        const addr_ptr: *const [4]u8 = @ptrCast(&sin.addr);
        const port = std.mem.bigToNative(u16, sin.port);
        const b = addr_ptr.*;
        try writer.print("{d}.{d}.{d}.{d}:{d}", .{ b[0], b[1], b[2], b[3], port });
        return;
    }
    if (fam == socket.AF.INET6) {
        const sin6: *const socket.sockaddr_in6 = @ptrCast(@alignCast(addr.sockaddrConst()));
        const port = std.mem.bigToNative(u16, sin6.port);
        const b = sin6.addr;
        const w0: u16 = (@as(u16, b[0]) << 8) | b[1];
        const w1: u16 = (@as(u16, b[2]) << 8) | b[3];
        const w2: u16 = (@as(u16, b[4]) << 8) | b[5];
        const w3: u16 = (@as(u16, b[6]) << 8) | b[7];
        const w4: u16 = (@as(u16, b[8]) << 8) | b[9];
        const w5: u16 = (@as(u16, b[10]) << 8) | b[11];
        const w6: u16 = (@as(u16, b[12]) << 8) | b[13];
        const w7: u16 = (@as(u16, b[14]) << 8) | b[15];
        try writer.print("[{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}]:{d}", .{ w0, w1, w2, w3, w4, w5, w6, w7, port });
        return;
    }

    try writer.print("<unknown address family={d}>", .{fam});
}

pub fn formatAddress(buf: []u8, addr: *const Address) ![]const u8 {
    var fbs = std.Io.Writer.fixed(buf);
    try writeAddress(addr, &fbs);
    return fbs.buffered();
}

pub fn initIp4(bytes: [4]u8, port: u16) Address {
    var storage: socket.sockaddr_storage = std.mem.zeroes(socket.sockaddr_storage);
    const sin: *socket.sockaddr_in = @ptrCast(@alignCast(&storage));
    if (@hasField(socket.sockaddr_in, "len")) sin.len = @sizeOf(socket.sockaddr_in);
    sin.family = @intCast(socket.AF.INET);
    sin.port = std.mem.nativeToBig(u16, port);
    const addr_ptr: [*]u8 = @ptrCast(&sin.addr);
    @memcpy(addr_ptr[0..4], &bytes);
    return .{ .storage = storage, .len = @sizeOf(socket.sockaddr_in) };
}

pub fn initIp6(bytes: [16]u8, port: u16, flowinfo: u32, scope_id: u32) Address {
    var storage: socket.sockaddr_storage = std.mem.zeroes(socket.sockaddr_storage);
    const sin6: *socket.sockaddr_in6 = @ptrCast(@alignCast(&storage));
    if (@hasField(socket.sockaddr_in6, "len")) sin6.len = @sizeOf(socket.sockaddr_in6);
    sin6.family = @intCast(socket.AF.INET6);
    sin6.port = std.mem.nativeToBig(u16, port);
    sin6.flowinfo = flowinfo;
    sin6.scope_id = scope_id;
    @memcpy(sin6.addr[0..16], &bytes);
    return .{ .storage = storage, .len = @sizeOf(socket.sockaddr_in6) };
}

fn addressFromIpLiteral(ip: std.Io.net.IpAddress) Address {
    return switch (ip) {
        .ip4 => |a| initIp4(a.bytes, a.port),
        .ip6 => |a| initIp6(a.bytes, a.port, a.flow, a.interface.index),
    };
}

fn addressFromSockaddr(addr: *const socket.sockaddr, addr_len: usize) !Address {
    const family = @as(u32, @intCast(addr.family));
    const min_len = Address.normalizedSockLenForFamily(family) catch return error.AddressFamilyUnsupported;
    if (addr_len < min_len) return error.InvalidIpAddress;
    if (addr_len > @sizeOf(socket.sockaddr_storage)) return error.AddressTooLarge;

    var storage: socket.sockaddr_storage = std.mem.zeroes(socket.sockaddr_storage);
    const dst: [*]u8 = @ptrCast(&storage);
    const src: [*]const u8 = @ptrCast(addr);
    @memcpy(dst[0..addr_len], src[0..addr_len]);

    return .{
        .storage = storage,
        .len = @intCast(addr_len),
    };
}

fn resolveHostName(address_str: []const u8, port: u16) !Address {
    try std.Io.net.HostName.validate(address_str);

    var name_buffer: [std.Io.net.HostName.max_len + 1]u8 = undefined;
    const name_c = std.mem.printSentinel(&name_buffer, "{s}", .{address_str}, 0) catch return error.InvalidHostName;

    var port_buffer: [16]u8 = undefined;
    const port_c = std.mem.printSentinel(&port_buffer, "{d}", .{port}, 0) catch return error.InvalidPort;

    const api = if (builtin.os.tag == .windows) wsa else std.c;
    var hints = std.mem.zeroes(api.addrinfo);
    hints.flags = if (builtin.os.tag == .windows) wsa.AI.NUMERICSERV else .{ .NUMERICSERV = true };

    var results: ?*api.addrinfo = null;
    const rc = api.getaddrinfo(name_c.ptr, port_c.ptr, &hints, &results);
    if (builtin.os.tag == .windows) {
        switch (rc) {
            0 => {},
            wsa.EAI.AGAIN, wsa.EAI.FAIL => return error.NameServerFailure,
            wsa.EAI.FAMILY => return error.AddressFamilyUnsupported,
            wsa.EAI.MEMORY => return error.SystemResources,
            else => return error.UnknownHostName,
        }
    } else switch (rc) {
        @as(std.c.EAI, @fromBackingInt(0)) => {},
        .AGAIN, .FAIL => return error.NameServerFailure,
        .ADDRFAMILY, .FAMILY => return error.AddressFamilyUnsupported,
        .MEMORY => return error.SystemResources,
        .SYSTEM => return error.LookupSystemFailed,
        else => return error.UnknownHostName,
    }
    defer if (results) |res| api.freeaddrinfo(res);

    var it = results;
    while (it) |info| : (it = info.next) {
        const addr = info.addr orelse continue;
        const family = @as(u32, @intCast(addr.family));
        if (family != socket.AF.INET and family != socket.AF.INET6) continue;
        return addressFromSockaddr(addr, std.math.cast(usize, info.addrlen) orelse return error.InvalidIpAddress);
    }

    return error.NoAddressReturned;
}

/// Parse literals without invoking the system resolver.
pub fn parseIpLiteral(address_str: []const u8, port: u16) !Address {
    const ip = std.Io.net.IpAddress.parse(address_str, port) catch return error.InvalidIpAddress;
    return addressFromIpLiteral(ip);
}

pub fn parseIpLiteralBytes(address_str: []const u8) !IpBytes {
    const ip = std.Io.net.IpAddress.parse(address_str, 0) catch return error.InvalidIpAddress;
    return switch (ip) {
        .ip4 => |a| .{ .ip4 = a.bytes },
        .ip6 => |a| .{ .ip6 = a.bytes },
    };
}

/// Hostnames may block in getaddrinfo. Keep this off the query path.
pub fn resolveAddressBlocking(
    address_str: []const u8,
    port: u16,
) !Address {
    return parseIpLiteral(address_str, port) catch resolveHostName(address_str, port);
}

pub fn isIpAddress(address_str: []const u8) bool {
    if (std.Io.net.IpAddress.parse(address_str, 0)) |_| return true else |_| return false;
}
