// Reserves loopback ports across TCP/UDP and configures cross-platform bind exclusivity for tests.
const std = @import("std");
const builtin = @import("builtin");
const compat = @import("wizdns").platform.compat;
const socket = compat.socket;

/// Darwin drops SYNs to a bound non-listening socket, so refusal tests must release it first.
pub fn releasedTcpAddress() !compat.dns_resolve.Address {
    var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const fd = try socket.socket(address.family(), socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(fd);
    try configureReservation(fd);
    try socket.bind(fd, address.sockaddrConst(), address.getOsSockLen());
    try socket.getsockname(fd, address.sockaddrMut(), &address.len);
    // shortcut: another process can claim the released port; use refusal injection if CI contention requires it.
    return address;
}

pub fn configureReservation(fd: socket.socket_t) !void {
    return socket.setExclusiveAddressUse(fd);
}

pub fn configureListener(fd: socket.socket_t) !void {
    if (builtin.os.tag == .windows) return socket.setExclusiveAddressUse(fd);
    return socket.setReuseAddr(fd, true);
}

/// Try the same address-reuse bind a listener might use; never suppress unexpected failures.
pub fn allowsReuseBind(port: u16, tcp: bool) !bool {
    const fd = try socket.socket(socket.AF.INET, if (tcp) socket.SOCK.STREAM else socket.SOCK.DGRAM, if (tcp) socket.IPPROTO.TCP else socket.IPPROTO.UDP);
    defer socket.close(fd);
    try socket.setReuseAddr(fd, true);
    const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    socket.bind(fd, address.sockaddrConst(), address.getOsSockLen()) catch |err| {
        if (socket.isBindConflict(err)) return false;
        return err;
    };
    return true;
}

pub fn hasExclusiveBind(fd: socket.socket_t) !bool {
    var value: i32 = undefined;
    var len: socket.socklen_t = @sizeOf(i32);
    const option = if (builtin.os.tag == .windows) socket.SO.EXCLUSIVEADDRUSE else socket.SO.REUSEADDR;
    try socket.getsockopt(fd, socket.SOL.SOCKET, option, std.mem.asBytes(&value), &len);
    return if (builtin.os.tag == .windows) value != 0 else value == 0;
}

pub const DualProtocolPort = struct {
    port: u16,
    tcp: ?socket.socket_t,
    udp: ?socket.socket_t,

    pub fn init() !DualProtocolPort {
        var rejected: [64]socket.socket_t = undefined;
        var rejected_count: usize = 0;
        defer for (rejected[0..rejected_count]) |fd| socket.close(fd);
        var last_conflict: anyerror = error.AddressInUse;
        for (0..rejected.len) |attempt| {
            // TCP and UDP have independent dynamic/excluded ranges; alternate the selecting namespace.
            const tcp_first = attempt % 2 == 0;
            const first = try socket.socket(socket.AF.INET, if (tcp_first) socket.SOCK.STREAM else socket.SOCK.DGRAM, if (tcp_first) socket.IPPROTO.TCP else socket.IPPROTO.UDP);
            var keep_first = false;
            defer if (!keep_first) socket.close(first);
            try configureReservation(first);
            var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
            try socket.bind(first, address.sockaddrConst(), address.getOsSockLen());
            try socket.getsockname(first, address.sockaddrMut(), &address.len);
            const second = try socket.socket(socket.AF.INET, if (tcp_first) socket.SOCK.DGRAM else socket.SOCK.STREAM, if (tcp_first) socket.IPPROTO.UDP else socket.IPPROTO.TCP);
            var keep_second = false;
            defer if (!keep_second) socket.close(second);
            try configureReservation(second);
            socket.bind(second, address.sockaddrConst(), address.getOsSockLen()) catch |err| {
                if (!socket.isBindConflict(err)) return err;
                last_conflict = err;
                rejected[rejected_count] = first;
                rejected_count += 1;
                keep_first = true;
                continue;
            };
            keep_first = true;
            keep_second = true;
            return .{ .port = address.getPort(), .tcp = if (tcp_first) first else second, .udp = if (tcp_first) second else first };
        }
        return last_conflict;
    }

    pub fn releaseUdp(self: *DualProtocolPort) void {
        if (self.udp) |fd| socket.close(fd);
        self.udp = null;
    }

    pub fn deinit(self: *DualProtocolPort) void {
        self.releaseUdp();
        if (self.tcp) |fd| socket.close(fd);
        self.tcp = null;
    }
};

/// The caller owns each reservation; failed initialization releases the completed prefix.
pub fn reserve(comptime count: usize) ![count]DualProtocolPort {
    var ports: [count]DualProtocolPort = undefined;
    var initialized: usize = 0;
    errdefer for (ports[0..initialized]) |*port| port.deinit();
    for (&ports) |*port| {
        port.* = try DualProtocolPort.init();
        initialized += 1;
    }
    return ports;
}
