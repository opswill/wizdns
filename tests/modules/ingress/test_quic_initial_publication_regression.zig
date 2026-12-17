// Failed QUIC Initial publication removes bootstrap aliases before destroying the connection.
const std = @import("std");
const wizdns = @import("wizdns");
const quic = wizdns.internals.transport.quic.runtime;
const loop = wizdns.internals.ingress.quic.connection_loop;
const routing = wizdns.internals.ingress.quic.connection_routes;
const Routes = routing.Routes(Connection);
const Datagram = wizdns.internals.runtime.listener.datagram_runtime.Runtime;
const compat = wizdns.platform.compat;
const ngtcp2 = wizdns.platform.bindings.quic;
const Capacity = wizdns.runtime.capacity.Capacity;
const Retirements = struct {};
const Stats = struct { accepted: usize = 0, live_peak: usize = 0 };

fn cid(value: u8) ngtcp2.ConnectionID {
    var id: ngtcp2.ConnectionID = undefined;
    ngtcp2.cid_init(&id, &.{value}, 1);
    return id;
}

const Connection = struct {
    routes: *Routes,
    route: routing.Lease = undefined,
    initial_dcid: ngtcp2.ConnectionID = undefined,
    server_scid: ngtcp2.ConnectionID = undefined,
    retirement_queue: ?*Retirements = null,
    closed: bool = false,
    close_error: ?ngtcp2.c.ngtcp2_ccerr = null,
    pending_packet: quic.PendingPacket = .{},
    destroyed: bool = false,
    clean_at_destroy: bool = false,
    conn: *ngtcp2.Connection = undefined,
    path_storage: ngtcp2.PathStorage = undefined,

    pub fn markClosed(self: *@This()) void {
        self.closed = true;
    }
    pub fn requestFlush(_: *@This()) void {}
    pub fn deinit(self: *@This()) void {
        self.routes.retire(self.route) catch unreachable;
        self.clean_at_destroy = self.routes.lookup(quic.CidKey.fromCid(cid(77))) == null;
        self.destroyed = true;
        self.routes.release(self.route) catch unreachable;
    }
};

const Context = struct {
    runtime: *Datagram,
    candidate: *Connection,
    retry_secret: [32]u8 = @splat(7),
    listener_name: []const u8 = "publication-failure",
    retirements: *Retirements,
    stats: *Stats,
    sender: *wizdns.internals.ingress.quic.send_queue.Queue.Endpoint,

    fn create(self: *const @This(), owner: *Routes.Owner, route: routing.Lease, _: compat.socket.sockaddr_storage, _: compat.socket.socklen_t, dcid: ngtcp2.ConnectionID, _: ngtcp2.ConnectionID, _: ?quic.ValidatedRetry) !*Connection {
        self.candidate.initial_dcid = dcid;
        self.candidate.routes = owner.routes;
        self.candidate.route = route;
        // A bootstrap callback can publish a CID before Initial/server aliases are registered.
        try owner.routes.add(route, quic.CidKey.fromCid(cid(77)));
        return self.candidate;
    }
};

test "QUIC Initial publication: failed alias registration withdraws bootstrap CID before destruction" {
    const a = std.testing.allocator;
    var connections: Capacity = .{ .limit = 2 };
    const routes = try Routes.create(a, &connections, 1);
    defer routes.destroy();
    var runtime = Datagram.init(a, &connections);
    var existing: Connection = .{ .routes = routes, .server_scid = cid(21) };
    const existing_key = quic.CidKey.fromCid(existing.server_scid);
    existing.route = (try routes.reserve(0, existing_key)).lease;
    try routes.commit(existing.route, &existing, existing_key);
    defer existing.deinit();
    var candidate: Connection = .{ .routes = routes, .server_scid = existing.server_scid };
    var retirements: Retirements = .{};
    var stats: Stats = .{};
    const output = try wizdns.internals.ingress.quic.send_queue.Queue.create(a, 2, 1);
    defer output.destroy();
    const context: Context = .{ .sender = &output.endpoints[0], .runtime = &runtime, .candidate = &candidate, .retirements = &retirements, .stats = &stats };
    var packet: [1200]u8 = @splat(0);
    packet[0] = 0xc0;
    std.mem.writeInt(u32, packet[1..5], ngtcp2.c.NGTCP2_PROTO_VER_V1, .big);
    packet[5] = 8;
    @memset(packet[6..14], 1);
    packet[14] = 8;
    @memset(packet[15..23], 2);
    packet[23] = 0;
    const payload_length = packet.len - 26;
    packet[24] = 0x40 | (payload_length >> 8);
    packet[25] = @truncate(payload_length);
    var header: ngtcp2.c.ngtcp2_pkt_hd = undefined;
    try std.testing.expectEqual(0, ngtcp2.c.ngtcp2_accept(&header, &packet, packet.len));
    var active: usize = 0;
    const peer = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 12345);
    const Ingress = loop.PacketIngress(Connection, Context, Routes.Owner, "test.quic", "test", Context.create);
    const sock = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(sock);
    const reservation = (try wizdns.internals.ingress.quic.packet_router.route(routes, &context.retry_secret, &active, sock, &peer.storage, peer.len, &packet)).?;
    active = 0;
    Ingress.processInboundPacket(&context, &routes.owners[0], reservation.lease, &active, peer.storage, peer.len, &packet);
    try std.testing.expect(candidate.closed and candidate.destroyed and candidate.clean_at_destroy);
    try std.testing.expect(candidate.retirement_queue == null);
    try std.testing.expectEqual(1, routes.snapshot().keys);
    try std.testing.expect(routes.owners[0].resolve(routes.lookup(existing_key).?).?.live == &existing);
    try std.testing.expectEqual(1, connections.active.load(.acquire));
    try std.testing.expectEqual(0, active);
    try std.testing.expectEqual(0, stats.accepted);
    try std.testing.expectEqual(0, stats.live_peak);
    candidate.destroyed = false;
    packet[23] = 1;
    packet[24] = 0;
    std.mem.writeInt(u16, packet[25..27], 0x4000 | @as(u16, @intCast(packet.len - 27)), .big);
    const expired_pending = (try routes.reserve(0, quic.CidKey.fromCid(header.dcid))).lease;
    Ingress.processInboundPacket(&context, &routes.owners[0], expired_pending, &active, peer.storage, peer.len, &packet);
    try std.testing.expect(!candidate.destroyed);
    try std.testing.expect(routes.owners[0].resolve(expired_pending) == null);
    try std.testing.expectEqual(1, connections.active.load(.acquire));
}
