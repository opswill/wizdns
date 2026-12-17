// Test support for dns query client.

const std = @import("std");
const wizdns = @import("wizdns");

pub const socket = wizdns.platform.compat.socket;
pub const net = wizdns.platform.compat.net;
pub const dns_resolve = wizdns.platform.compat.dns_resolve;
pub const time = wizdns.platform.compat.time;
pub const buildDnsQuery = @import("dns_helpers.zig").buildDnsQuery;

pub fn queryDnsOverUdpRaw(port: u16, packet: []const u8, timeout_ms: u32, allocator: std.mem.Allocator) ![]u8 {
    const sockfd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(sockfd);

    const dest = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    const deadline_ns = net.makeDeadlineNs(timeout_ms);
    socket.connect(sockfd, dest.sockaddrConst(), dest.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        else => return err,
    };
    try net.waitConnect(sockfd, deadline_ns);
    if (try net.send(sockfd, packet, 0) != packet.len) return error.ShortWrite;
    var resp_buf: [wizdns.wire.dns.framing.MAX_PAYLOAD_BYTES]u8 = undefined;
    while (true) {
        try net.waitSocketUntil(sockfd, @intCast(wizdns.platform.compat.poll.POLL.IN), deadline_ns);
        const n = net.recv(sockfd, &resp_buf, 0) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            else => return err,
        };
        return try allocator.dupe(u8, resp_buf[0..n]);
    }
}

pub fn queryDnsOverUdp(port: u16, qname: []const u8, qtype: u16, id: u16, timeout_ms: u32, allocator: std.mem.Allocator) ![]u8 {
    const packet = try buildDnsQuery(allocator, id, qname, qtype);
    defer allocator.free(packet);
    return try queryDnsOverUdpRaw(port, packet, timeout_ms, allocator);
}
