// UDP query fixtures accept replies only from the requested peer.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const client = @import("../../support/dns/dns_query_client.zig");

const Peer = struct {
    fd: compat.socket.socket_t,
    failure: ?anyerror = null,
    requests: usize = 0,
    sent_at: u64 = 0,

    fn run(self: *Peer) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }
    fn serve(self: *Peer) !void {
        try compat.net.waitReadable(self.fd, 2000);
        var bytes: [512]u8 = undefined;
        var from = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        _ = try compat.net.recvfrom(self.fd, &bytes, 0, from.sockaddrMut(), &from.len);
        self.requests += 1;
        const foreign = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
        defer compat.socket.close(foreign);
        try std.testing.expectEqual(@as(usize, 7), try compat.net.sendto(foreign, "foreign", 0, from.sockaddrConst(), from.getOsSockLen()));
        self.sent_at = compat.time.monotonicNs();
    }
};

test "UDP query fixture ignores a datagram sent from an unrelated port" {
    const fd = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(fd);
    var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try compat.socket.bind(fd, address.sockaddrConst(), address.getOsSockLen());
    try compat.socket.getsockname(fd, address.sockaddrMut(), &address.len);
    var peer: Peer = .{ .fd = fd };
    const worker = try std.Thread.spawn(.{}, Peer.run, .{&peer});
    var finished_at: u64 = 0;
    {
        defer worker.join();
        try std.testing.expectError(error.Timeout, client.queryDnsOverUdp(address.getPort(), "peer.fixture.test", 1, 1234, 1000, std.testing.allocator));
        finished_at = compat.time.monotonicNs();
    }
    try std.testing.expect(peer.failure == null);
    try std.testing.expectEqual(@as(usize, 1), peer.requests);
    try std.testing.expect(peer.sent_at != 0 and peer.sent_at < finished_at);
}
