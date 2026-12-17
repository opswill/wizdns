// Test support for case upstream.

const std = @import("std");
const dns_client_runtime = @import("dns_client_runtime.zig");

pub const UdpMockUpstreamServer = struct {
    pub const Behavior = union(enum) {
        reject: u8,
        fixed_a: [4]u8,
        reply: @import("case_spec.zig").MockUdpReply,
    };

    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    thread: ?std.Thread = null,
    port: u16 = 0,
    behavior: Behavior = .{ .reject = 5 },

    pub fn init(self: *UdpMockUpstreamServer, requested_port: u16, behavior: Behavior) !void {
        if (self.thread != null) return error.AlreadyRunning;
        self.stop.store(false, .seq_cst);
        self.behavior = behavior;

        const fd = try dns_client_runtime.socket.socket(dns_client_runtime.socket.AF.INET, dns_client_runtime.socket.SOCK.DGRAM, dns_client_runtime.socket.IPPROTO.UDP);
        errdefer dns_client_runtime.socket.close(fd);
        try @import("../../support/core/port_reservation.zig").configureReservation(fd);

        var addr = dns_client_runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, requested_port);
        try dns_client_runtime.socket.bind(fd, addr.sockaddrConst(), addr.getOsSockLen());
        try dns_client_runtime.socket.setNonBlocking(fd, true);

        var got: dns_client_runtime.dns_resolve.Address = .{ .storage = std.mem.zeroes(dns_client_runtime.socket.sockaddr_storage), .len = @sizeOf(dns_client_runtime.socket.sockaddr_storage) };
        try dns_client_runtime.socket.getsockname(fd, got.sockaddrMut(), &got.len);
        self.port = got.getPort();

        self.thread = try std.Thread.spawn(.{}, threadMain, .{ self, fd });
    }

    pub fn deinit(self: *UdpMockUpstreamServer) void {
        self.stop.store(true, .seq_cst);
        if (self.thread) |thread| thread.join();
        self.thread = null;
    }

    fn threadMain(self: *UdpMockUpstreamServer, fd: dns_client_runtime.socket.socket_t) void {
        defer dns_client_runtime.socket.close(fd);

        var buf: [dns_client_runtime.dns.framing.MAX_PAYLOAD_BYTES]u8 = undefined;
        while (!self.stop.load(.seq_cst)) {
            var pfds = [_]dns_client_runtime.poll.pollfd{.{ .fd = fd, .events = @intCast(dns_client_runtime.poll.POLL.IN), .revents = 0 }};
            const ready = dns_client_runtime.poll.poll(&pfds, 100) catch |err| switch (err) {
                error.Interrupted => continue,
                else => return,
            };
            if (ready == 0) continue;
            var from: dns_client_runtime.dns_resolve.Address = .{ .storage = std.mem.zeroes(dns_client_runtime.socket.sockaddr_storage), .len = @sizeOf(dns_client_runtime.socket.sockaddr_storage) };
            var from_len = from.len;
            const n = dns_client_runtime.net.recvfrom(fd, buf[0..], 0, from.sockaddrMut(), &from_len) catch |err| switch (err) {
                error.WouldBlock => continue,
                error.Interrupted => continue,
                // Windows queues ICMP errors when a response reaches an already
                // closed client port; the mock socket must stay usable.
                error.ConnectionReset, error.IoFailed => continue,
                else => return,
            };
            from.len = from_len;
            if (n < 12) continue;

            const allocator = std.testing.allocator;
            const resp = switch (self.behavior) {
                .reject => |rcode| dns_client_runtime.dns.buildRejectResponse(buf[0..n], rcode, allocator) catch continue,
                .reply => |reply| dns_client_runtime.dns.buildReplyResponse(buf[0..n], reply.rcode, .{}, reply.answer, reply.authority, reply.additional, allocator) catch continue,
                .fixed_a => |ip| blk: {
                    var ip_buf: [16]u8 = undefined;
                    const ip_text = std.mem.print(&ip_buf, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }) catch continue;
                    break :blk dns_client_runtime.dns.buildHostsResponse(buf[0..n], &.{ip_text}, 1, allocator) catch continue;
                },
            };
            defer allocator.free(resp);

            _ = dns_client_runtime.net.sendto(fd, resp, 0, from.sockaddrConst(), from.getOsSockLen()) catch {};
        }
    }
};
