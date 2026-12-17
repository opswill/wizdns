// Test support for counting udp server.

const std = @import("std");
const wizdns = @import("wizdns");

pub const dns = wizdns.wire.dns;
const socket = wizdns.platform.compat.socket;
const poll = wizdns.platform.compat.poll;
const net = wizdns.platform.compat.net;
const dns_resolve = wizdns.platform.compat.dns_resolve;

pub const QueryBehavior = union(enum) {
    reject: struct {
        rcode: u4,
        soa: bool = false,
        delay_ms: u32 = 0,
    },
    no_response,
    fixed_a: struct {
        ip: [4]u8,
        ttl: u32 = 600,
        delay_ms: u32 = 0,
    },
    fixed_aaaa: struct {
        ip: [16]u8,
        ttl: u32 = 600,
        delay_ms: u32 = 0,
    },
};

pub const CountingUdpServer = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    behavior: QueryBehavior = .no_response,
    port: u16 = 0,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    stopped: std.Io.Event = .unset,
    request_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    last_query_len: std.atomic.Value(u16) = std.atomic.Value(u16).init(0),
    last_query: [dns.framing.MAX_PAYLOAD_BYTES]u8 = undefined,
    mutex: std.Io.Mutex = .init,

    pub fn init(self: *CountingUdpServer, requested_port: u16, behavior: QueryBehavior) !void {
        if (self.thread != null) return error.AlreadyRunning;
        self.behavior = behavior;
        self.stop.store(false, .seq_cst);
        self.stopped = .unset;
        self.request_total.store(0, .seq_cst);
        self.last_query_len.store(0, .seq_cst);

        const fd = try socket.socket(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
        errdefer socket.close(fd);
        try @import("../core/port_reservation.zig").configureReservation(fd);

        var bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, requested_port);
        try socket.bind(fd, bind_addr.sockaddrConst(), bind_addr.getOsSockLen());
        // Avoid SO_RCVTIMEO on Windows: cancelling a timed-out recvfrom IRP can drop an arriving datagram.
        try socket.setNonBlocking(fd, true);

        var got: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
        try socket.getsockname(fd, got.sockaddrMut(), &got.len);
        self.port = got.getPort();
        self.thread = try std.Thread.spawn(.{}, threadMain, .{ self, fd });
    }

    pub fn deinit(self: *CountingUdpServer) void {
        self.stop.store(true, .seq_cst);
        self.stopped.set(std.testing.io);
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    pub fn queryCount(self: *const CountingUdpServer) u32 {
        return self.request_total.load(.seq_cst);
    }

    pub fn setBehavior(self: *CountingUdpServer, behavior: QueryBehavior) void {
        self.mutex.lockUncancelable(std.testing.io);
        defer self.mutex.unlock(std.testing.io);
        self.behavior = behavior;
    }

    pub fn copyLastQuery(self: *CountingUdpServer, allocator: std.mem.Allocator) ![]u8 {
        self.mutex.lockUncancelable(std.testing.io);
        defer self.mutex.unlock(std.testing.io);
        const len = self.last_query_len.load(.seq_cst);
        return try allocator.dupe(u8, self.last_query[0..len]);
    }

    fn threadMain(self: *CountingUdpServer, fd: socket.socket_t) void {
        defer socket.close(fd);
        const allocator = self.allocator;

        var buf: [dns.framing.MAX_PAYLOAD_BYTES]u8 = undefined;
        while (!self.stop.load(.seq_cst)) {
            var pfds = [_]poll.pollfd{.{ .fd = fd, .events = @intCast(poll.POLL.IN), .revents = 0 }};
            const ready = poll.poll(&pfds, 100) catch |err| switch (err) {
                error.Interrupted => continue,
                else => return,
            };
            if (ready == 0) continue;
            var src: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
            var src_len: socket.socklen_t = src.getOsSockLen();

            const n = net.recvfrom(fd, buf[0..], 0, src.sockaddrMut(), &src_len) catch |err| switch (err) {
                error.WouldBlock => continue,
                error.Interrupted => continue,
                // Windows queues ICMP errors when a response reaches a closed
                // client port; the fixture socket must stay usable.
                error.ConnectionReset, error.IoFailed => continue,
                else => return,
            };

            self.mutex.lockUncancelable(std.testing.io);
            @memcpy(self.last_query[0..n], buf[0..n]);
            self.last_query_len.store(@intCast(n), .seq_cst);
            const behavior = self.behavior;
            _ = self.request_total.fetchAdd(1, .seq_cst);
            self.mutex.unlock(std.testing.io);

            const delay_ms = switch (behavior) {
                .no_response => continue,
                inline else => |cfg| cfg.delay_ms,
            };
            if (delay_ms > 0) {
                self.stopped.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromMilliseconds(delay_ms), .clock = .awake } }) catch |err| switch (err) {
                    error.Timeout => {},
                    else => return,
                };
                if (self.stop.load(.seq_cst)) return;
            }
            switch (behavior) {
                .no_response => continue,
                .reject => |cfg| {
                    var resp = dns.buildRejectResponse(buf[0..n], cfg.rcode, allocator) catch continue;
                    if (cfg.soa) {
                        // Root MNAME and RNAME, five 32-bit fields, 30 s SOA TTL and MINIMUM.
                        const offset = resp.len;
                        resp = allocator.realloc(resp, offset + 34) catch {
                            allocator.free(resp);
                            continue;
                        };
                        resp[9] = 1;
                        @memcpy(resp[offset..], &[_]u8{ 0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 30, 0, 22, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 120, 0, 0, 0, 30 });
                    }
                    defer allocator.free(resp);
                    _ = net.sendto(fd, resp, 0, src.sockaddrConst(), src_len) catch {};
                },
                .fixed_a => |cfg| {
                    var ip_buf: [16]u8 = undefined;
                    const ip_text = std.mem.print(&ip_buf, "{d}.{d}.{d}.{d}", .{ cfg.ip[0], cfg.ip[1], cfg.ip[2], cfg.ip[3] }) catch continue;
                    const resp = dns.buildHostsResponseWithOptions(buf[0..n], &.{ip_text}, 1, .{}, cfg.ttl, allocator) catch continue;
                    defer allocator.free(resp);
                    _ = net.sendto(fd, resp, 0, src.sockaddrConst(), src_len) catch {};
                },
                .fixed_aaaa => |cfg| {
                    var ip_buf: [40]u8 = undefined;
                    const ip_text = std.mem.print(
                        &ip_buf,
                        "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}",
                        .{
                            cfg.ip[0],  cfg.ip[1],  cfg.ip[2],  cfg.ip[3],
                            cfg.ip[4],  cfg.ip[5],  cfg.ip[6],  cfg.ip[7],
                            cfg.ip[8],  cfg.ip[9],  cfg.ip[10], cfg.ip[11],
                            cfg.ip[12], cfg.ip[13], cfg.ip[14], cfg.ip[15],
                        },
                    ) catch continue;
                    const resp = dns.buildHostsResponseWithOptions(buf[0..n], &.{ip_text}, 28, .{}, cfg.ttl, allocator) catch continue;
                    defer allocator.free(resp);
                    _ = net.sendto(fd, resp, 0, src.sockaddrConst(), src_len) catch {};
                },
            }
        }
    }
};
