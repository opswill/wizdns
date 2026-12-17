// Test support for socks5 proxy server.

const std = @import("std");
const wizdns = @import("wizdns");

const socket = wizdns.platform.compat.socket;
const net = wizdns.platform.compat.net;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const poll = wizdns.platform.compat.poll;
const wakeup = wizdns.platform.compat.wakeup;
const stream_io = @import("dns_client_runtime.zig");

const Socks5ProxyAuth = struct {
    username: []const u8,
    password: []const u8,
};

fn sendAll(fd: socket.socket_t, data: []const u8) !void {
    return net.sendAll(fd, data, net.makeDeadlineNs(2000));
}

pub const Socks5ProxyServer = struct {
    auth: ?Socks5ProxyAuth = null,
    listen_fd: ?socket.socket_t = null,
    wakeup_sock: ?wakeup.WakeupSocket = null,
    port: u16 = 0,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    connect_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    udp_associate_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    auth_success_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    auth_failure_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    pub fn init(self: *Socks5ProxyServer, auth: ?Socks5ProxyAuth) !void {
        if (self.thread != null or self.listen_fd != null) return error.AlreadyRunning;
        errdefer {
            self.listen_fd = null;
            self.port = 0;
        }
        self.auth = auth;
        self.stop.store(false, .seq_cst);
        self.connect_total.store(0, .seq_cst);
        self.udp_associate_total.store(0, .seq_cst);
        self.auth_success_total.store(0, .seq_cst);
        self.auth_failure_total.store(0, .seq_cst);

        self.wakeup_sock = try wakeup.WakeupSocket.init();
        errdefer {
            self.wakeup_sock.?.deinit();
            self.wakeup_sock = null;
        }

        const fd = try socket.socket(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
        errdefer socket.close(fd);

        try @import("../../support/core/port_reservation.zig").configureListener(fd);

        var bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.bind(fd, bind_addr.sockaddrConst(), bind_addr.getOsSockLen());
        try socket.listen(fd, 16);
        try socket.setNonBlocking(fd, true);

        var got: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
        try socket.getsockname(fd, got.sockaddrMut(), &got.len);
        self.listen_fd = fd;
        self.port = got.getPort();
        self.thread = try std.Thread.spawn(.{}, threadMain, .{self});
    }

    pub fn deinit(self: *Socks5ProxyServer) void {
        self.stop.store(true, .seq_cst);
        if (self.wakeup_sock) |*w| w.trigger();
        if (self.thread) |t| t.join();
        if (self.listen_fd) |fd| socket.close(fd);
        if (self.wakeup_sock) |*w| w.deinit();
        self.listen_fd = null;
        self.wakeup_sock = null;
        self.thread = null;
    }

    pub fn connectCount(self: *const Socks5ProxyServer) u32 {
        return self.connect_total.load(.seq_cst);
    }

    pub fn udpAssociateCount(self: *const Socks5ProxyServer) u32 {
        return self.udp_associate_total.load(.seq_cst);
    }

    pub fn authSuccessCount(self: *const Socks5ProxyServer) u32 {
        return self.auth_success_total.load(.seq_cst);
    }

    pub fn authFailureCount(self: *const Socks5ProxyServer) u32 {
        return self.auth_failure_total.load(.seq_cst);
    }

    fn readExact(self: *Socks5ProxyServer, conn: socket.socket_t, buf: []u8) !void {
        return stream_io.recvExactOrStop(conn, buf, self.wakeup_sock.?.recv_sock, &self.stop, net.makeDeadlineNs(2000));
    }

    fn addressFromRequest(atyp: u8, data: []const u8, port: u16) !dns_resolve.Address {
        return switch (atyp) {
            0x01 => dns_resolve.initIp4(data[0..4].*, port),
            0x04 => dns_resolve.initIp6(data[0..16].*, port, 0, 0),
            0x03 => try dns_resolve.resolveAddressBlocking(data, port),
            else => error.UnsupportedSocks5Atyp,
        };
    }

    fn relayTraffic(conn: socket.socket_t, target_fd: socket.socket_t, stop: *const std.atomic.Value(bool)) void {
        var buf: [4096]u8 = undefined;
        var watched = [_]poll.pollfd{
            .{ .fd = conn, .events = @intCast(poll.POLL.IN), .revents = 0 },
            .{ .fd = target_fd, .events = @intCast(poll.POLL.IN), .revents = 0 },
        };

        while (!stop.load(.seq_cst)) {
            _ = poll.poll(&watched, 50) catch return;
            for (watched, 0..) |ready, index| {
                if (ready.revents == 0) continue;
                const n = net.recv(ready.fd, &buf, 0) catch |err| switch (err) {
                    error.WouldBlock, error.Interrupted => continue,
                    else => return,
                };
                if (n == 0) return;
                sendAll(watched[1 - index].fd, buf[0..n]) catch return;
            }
        }
    }

    fn handleConnect(self: *Socks5ProxyServer, conn: socket.socket_t, atyp: u8, addr_data: []const u8, port: u16) !void {
        const target_addr = try addressFromRequest(atyp, addr_data, port);
        const target_fd = try socket.socketNonBlockingCloseOnExec(target_addr.family(), socket.SOCK.STREAM, socket.IPPROTO.TCP);
        defer socket.close(target_fd);
        socket.connect(target_fd, target_addr.sockaddrConst(), target_addr.getOsSockLen()) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => {},
            else => return err,
        };
        try net.waitConnect(target_fd, net.makeDeadlineNs(2000));

        var reply: [10]u8 = .{ 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 };
        _ = self.connect_total.fetchAdd(1, .seq_cst);
        _ = sendAll(conn, reply[0..]) catch return;
        relayTraffic(conn, target_fd, &self.stop);
    }

    fn addrEquals(a: dns_resolve.Address, b: dns_resolve.Address) bool {
        if (a.family() != b.family()) return false;
        if (a.getPort() != b.getPort()) return false;
        const a_ip = a.getIpBytes() catch return false;
        const b_ip = b.getIpBytes() catch return false;
        return switch (a_ip) {
            .ip4 => |bytes| switch (b_ip) {
                .ip4 => |other| std.mem.eql(u8, &bytes, &other),
                else => false,
            },
            .ip6 => |bytes| switch (b_ip) {
                .ip6 => |other| std.mem.eql(u8, &bytes, &other),
                else => false,
            },
        };
    }

    fn parseUdpTarget(packet: []const u8) !struct { target: dns_resolve.Address, payload_offset: usize } {
        if (packet.len < 10) return error.InvalidSocks5UdpPacket;
        if (packet[0] != 0 or packet[1] != 0 or packet[2] != 0) return error.InvalidSocks5UdpPacket;

        const atyp = packet[3];
        var off: usize = 4;
        var port: u16 = 0;
        return switch (atyp) {
            0x01 => blk: {
                if (packet.len < off + 4 + 2) return error.InvalidSocks5UdpPacket;
                var ip4: [4]u8 = undefined;
                @memcpy(ip4[0..], packet[off .. off + 4]);
                const addr = dns_resolve.initIp4(ip4, std.mem.readInt(u16, packet[off + 4 ..][0..2], .big));
                off += 6;
                break :blk .{ .target = addr, .payload_offset = off };
            },
            0x04 => blk: {
                if (packet.len < off + 16 + 2) return error.InvalidSocks5UdpPacket;
                port = std.mem.readInt(u16, packet[off + 16 ..][0..2], .big);
                var ip6: [16]u8 = undefined;
                @memcpy(ip6[0..], packet[off .. off + 16]);
                const addr = dns_resolve.initIp6(ip6, port, 0, 0);
                off += 18;
                break :blk .{ .target = addr, .payload_offset = off };
            },
            0x03 => blk: {
                const host_len = packet[off];
                off += 1;
                if (packet.len < off + host_len + 2) return error.InvalidSocks5UdpPacket;
                port = std.mem.readInt(u16, packet[off + host_len ..][0..2], .big);
                const addr = try dns_resolve.resolveAddressBlocking(packet[off .. off + host_len], port);
                off += host_len + 2;
                break :blk .{ .target = addr, .payload_offset = off };
            },
            else => return error.UnsupportedSocks5Atyp,
        };
    }

    fn buildUdpReply(target: dns_resolve.Address, payload: []const u8, out: []u8) !usize {
        var addr_buf: [16]u8 = undefined;
        const AddrInfo = struct { atyp: u8, addr_len: usize };
        const addr_info: AddrInfo = switch (try target.getIpBytes()) {
            .ip4 => |bytes| blk: {
                @memcpy(addr_buf[0..4], &bytes);
                break :blk AddrInfo{ .atyp = 0x01, .addr_len = 4 };
            },
            .ip6 => |bytes| blk: {
                @memcpy(addr_buf[0..16], &bytes);
                break :blk AddrInfo{ .atyp = 0x04, .addr_len = 16 };
            },
        };
        const port_be = try target.getPortNetworkBytes();

        var off: usize = 0;
        out[off] = 0;
        off += 1;
        out[off] = 0;
        off += 1;
        out[off] = 0;
        off += 1;
        out[off] = addr_info.atyp;
        off += 1;
        @memcpy(out[off .. off + addr_info.addr_len], addr_buf[0..addr_info.addr_len]);
        off += addr_info.addr_len;
        @memcpy(out[off .. off + 2], &port_be);
        off += 2;
        @memcpy(out[off .. off + payload.len], payload);
        return off + payload.len;
    }

    fn handleUdpAssociate(self: *Socks5ProxyServer, conn: socket.socket_t) !void {
        const relay_fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
        defer socket.close(relay_fd);
        try @import("../../support/core/port_reservation.zig").configureReservation(relay_fd);
        var bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.bind(relay_fd, bind_addr.sockaddrConst(), bind_addr.getOsSockLen());

        var got: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
        try socket.getsockname(relay_fd, got.sockaddrMut(), &got.len);
        const port_be = try got.getPortNetworkBytes();
        var reply: [10]u8 = .{ 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1] };
        _ = self.udp_associate_total.fetchAdd(1, .seq_cst);
        try sendAll(conn, reply[0..]);

        var client_addr: ?dns_resolve.Address = null;
        var buf: [65535]u8 = undefined;
        var wrapped: [65535]u8 = undefined;
        var watched = [_]poll.pollfd{
            .{ .fd = relay_fd, .events = @intCast(poll.POLL.IN), .revents = 0 },
            .{ .fd = conn, .events = @intCast(poll.POLL.IN), .revents = 0 },
        };

        while (!self.stop.load(.seq_cst)) {
            _ = try poll.poll(&watched, 50);
            var from: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
            var from_len: socket.socklen_t = from.getOsSockLen();
            const n = net.recvfrom(relay_fd, buf[0..], 0, from.sockaddrMut(), &from_len) catch |err| switch (err) {
                error.WouldBlock, error.Interrupted => {
                    var probe: [1]u8 = undefined;
                    const alive = net.recv(conn, probe[0..], 0) catch |recv_err| switch (recv_err) {
                        error.WouldBlock, error.Interrupted => 1,
                        else => 0,
                    };
                    if (alive == 0) return;
                    continue;
                },
                // Windows queues ICMP errors when a response reaches a closed
                // client port; the association must stay usable.
                error.ConnectionReset, error.IoFailed => continue,
                else => return,
            };

            if (client_addr == null or addrEquals(from, client_addr.?)) {
                client_addr = from;
                const parsed = parseUdpTarget(buf[0..n]) catch continue;
                const payload = buf[parsed.payload_offset..n];
                _ = net.sendto(relay_fd, payload, 0, parsed.target.sockaddrConst(), parsed.target.getOsSockLen()) catch {};
            } else {
                const total = buildUdpReply(from, buf[0..n], wrapped[0..]) catch continue;
                _ = net.sendto(relay_fd, wrapped[0..total], 0, client_addr.?.sockaddrConst(), client_addr.?.getOsSockLen()) catch {};
            }
        }
    }

    fn authenticate(self: *Socks5ProxyServer, conn: socket.socket_t) !bool {
        var header: [2]u8 = undefined;
        try self.readExact(conn, header[0..]);
        if (header[0] != 0x05) return false;
        const methods_len = header[1];
        var methods: [8]u8 = undefined;
        if (methods_len > methods.len) return false;
        try self.readExact(conn, methods[0..methods_len]);

        if (self.auth) |auth| {
            var selected: [2]u8 = .{ 0x05, 0xFF };
            for (methods[0..methods_len]) |method| {
                if (method == 0x02) {
                    selected[1] = 0x02;
                    break;
                }
            }
            try sendAll(conn, selected[0..]);
            if (selected[1] == 0xFF) {
                _ = self.auth_failure_total.fetchAdd(1, .seq_cst);
                return false;
            }

            var auth_hdr: [2]u8 = undefined;
            try self.readExact(conn, auth_hdr[0..]);
            if (auth_hdr[0] != 0x01) return false;
            const user_len = auth_hdr[1];
            var user_buf: [255]u8 = undefined;
            try self.readExact(conn, user_buf[0..user_len]);
            var pass_len_buf: [1]u8 = undefined;
            try self.readExact(conn, pass_len_buf[0..]);
            const pass_len = pass_len_buf[0];
            var pass_buf: [255]u8 = undefined;
            try self.readExact(conn, pass_buf[0..pass_len]);

            const ok = std.mem.eql(u8, user_buf[0..user_len], auth.username) and std.mem.eql(u8, pass_buf[0..pass_len], auth.password);
            const resp: [2]u8 = .{ 0x01, if (ok) 0x00 else 0x01 };
            // Publish the outcome before replying so a client that observes the
            // reply also observes the counter.
            if (ok) {
                _ = self.auth_success_total.fetchAdd(1, .seq_cst);
            } else {
                _ = self.auth_failure_total.fetchAdd(1, .seq_cst);
            }
            try sendAll(conn, resp[0..]);
            return ok;
        }

        const resp: [2]u8 = .{ 0x05, 0x00 };
        try sendAll(conn, resp[0..]);
        return true;
    }

    fn handleClient(self: *Socks5ProxyServer, conn: socket.socket_t) void {
        if (!(authenticate(self, conn) catch false)) return;

        var req_hdr: [4]u8 = undefined;
        self.readExact(conn, req_hdr[0..]) catch return;
        if (req_hdr[0] != 0x05) return;

        const atyp = req_hdr[3];
        var addr_storage: [255]u8 = undefined;
        const addr_len: usize = switch (atyp) {
            0x01 => 4,
            0x04 => 16,
            0x03 => blk: {
                var len_buf: [1]u8 = undefined;
                self.readExact(conn, len_buf[0..]) catch return;
                if (len_buf[0] == 0) return;
                break :blk len_buf[0];
            },
            else => return,
        };
        self.readExact(conn, addr_storage[0..addr_len]) catch return;
        var port_buf: [2]u8 = undefined;
        self.readExact(conn, port_buf[0..]) catch return;
        const port = std.mem.readInt(u16, port_buf[0..2], .big);

        switch (req_hdr[1]) {
            0x01 => handleConnect(self, conn, atyp, addr_storage[0..addr_len], port) catch {},
            0x03 => handleUdpAssociate(self, conn) catch {},
            else => {},
        }
    }

    fn threadMain(self: *Socks5ProxyServer) void {
        const wake_fd = self.wakeup_sock.?.recv_sock;
        while (!self.stop.load(.seq_cst)) {
            const conn = socket.accept(self.listen_fd.?, null, null) catch |err| switch (err) {
                error.WouldBlock => {
                    stream_io.waitSocketOrStop(self.listen_fd.?, @intCast(poll.POLL.IN), wake_fd, &self.stop, null) catch return;
                    continue;
                },
                error.Interrupted => continue,
                else => return,
            };
            socket.setNonBlocking(conn, true) catch {
                socket.close(conn);
                continue;
            };
            handleClient(self, conn);
            socket.close(conn);
        }
    }
};
