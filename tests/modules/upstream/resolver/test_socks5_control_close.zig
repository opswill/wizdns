// SOCKS5 UDP control closure wakes the resolver owner and fails active queries.
const std = @import("std");
const wizdns = @import("wizdns");
const socket = wizdns.platform.compat.socket;
const net = wizdns.platform.compat.net;
const address = wizdns.platform.compat.dns_resolve;
const shared = wizdns.internals.transport.socks5_address;
const clients = wizdns.internals.outbound.dns_client;
const buildQuery = @import("../../../support/dns/dns_helpers.zig").buildDnsQuery;
const upstream_blocking = @import("../../../support/dns/upstream_blocking.zig");

const Proxy = struct {
    listener: socket.socket_t,
    relay: socket.socket_t,
    relay_port: u16,
    err: ?anyerror = null,

    fn run(self: *@This()) void {
        self.serve() catch |err| {
            self.err = err;
        };
    }

    fn serve(self: *@This()) !void {
        try net.waitReadable(self.listener, 2000);
        const peer = try socket.accept(self.listener, null, null);
        defer socket.close(peer);
        try socket.setNonBlocking(peer, true);
        const deadline = net.makeDeadlineNs(2000);
        var greeting: [3]u8 = undefined;
        try shared.recvExact(peer, &greeting, deadline);
        try std.testing.expectEqualSlices(u8, &.{ 5, 1, 0 }, &greeting);
        try shared.sendAll(peer, &.{ 5, 0 }, deadline);
        var command: [10]u8 = undefined;
        try shared.recvExact(peer, &command, deadline);
        try std.testing.expectEqualSlices(u8, &.{ 5, 3, 0, 1 }, command[0..4]);
        var reply = [_]u8{ 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 };
        std.mem.writeInt(u16, reply[8..10], self.relay_port, .big);
        try shared.sendAll(peer, &reply, deadline);
        // Closing after a forwarded datagram exercises the established association,
        // with the owner waiting on UDP and the TCP read watch.
        try net.waitReadable(self.relay, 2000);
        var packet: [2048]u8 = undefined;
        _ = try net.recv(self.relay, &packet, 0);
    }
};

test "upstream.resolver: SOCKS5 control close fails UDP DoQ and H3 before query deadline" {
    for ([_]wizdns.wire.dns_transport.Protocol{ .udp, .doq, .doh3 }) |protocol| {
        try expectControlClosure(protocol);
    }
}

fn expectControlClosure(protocol: wizdns.wire.dns_transport.Protocol) !void {
    const allocator = std.testing.allocator;
    var proxy_address = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(listener);
    try socket.bind(listener, proxy_address.sockaddrConst(), proxy_address.getOsSockLen());
    try socket.listen(listener, 1);
    try socket.getsockname(listener, proxy_address.sockaddrMut(), &proxy_address.len);
    const relay = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(relay);
    var relay_address = address.initIp4(.{ 127, 0, 0, 1 }, 0);
    try socket.bind(relay, relay_address.sockaddrConst(), relay_address.getOsSockLen());
    try socket.getsockname(relay, relay_address.sockaddrMut(), &relay_address.len);
    var proxy = Proxy{ .listener = listener, .relay = relay, .relay_port = relay_address.getPort() };
    const thread = try std.Thread.spawn(.{}, Proxy.run, .{&proxy});
    var joined = false;
    defer if (!joined) thread.join();

    const driver = try clients.client.createAsyncDriver(std.testing.io, allocator, .{
        .protocol = protocol,
        .tls_config = .{ .insecure_skip_verify = true },
        .address = "1.1.1.1",
        .port = 53,
        .timeout_ms = 5000,
        .request_capacity = 1,
        .proxy = .{ .address = "127.0.0.1", .port = proxy_address.getPort() },
    });
    defer driver.deinit();
    var drivers = [_]clients.async_driver.AsyncDriver{driver};
    var resolver = wizdns.upstream.ProtocolResolver{
        .workers = 1,
        .name = "proxy-control-close",
        .allocator = allocator,
        .async_drivers = &drivers,
        .owns_async_drivers = false,
        .query_limit = 1,
        .protocol_type = protocol,
        .timeout_ms = 5000,
    };
    defer resolver.deinit();
    const query = try buildQuery(allocator, 42, "control-close.test", 1);
    defer allocator.free(query);
    const started = wizdns.platform.compat.time.monotonicNs();
    try std.testing.expectError(error.ConnectionClosed, upstream_blocking.queryBlocking(&resolver, "control-close.test", 1, query, "SOCKSTOP", null));
    const elapsed = wizdns.platform.compat.time.monotonicNs() - started;
    try std.testing.expect(elapsed < 4 * std.time.ns_per_s);
    thread.join();
    joined = true;
    if (proxy.err) |err| return err;
    try std.testing.expect(driver.pollFd() == null);
}
