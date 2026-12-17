// QUIC output follows the selected path and stops after connection closure.

const std = @import("std");
const wizdns = @import("wizdns");
const runtime = wizdns.internals.transport.quic.runtime;
const clients = wizdns.internals.outbound.dns_client;
const platform = wizdns.platform;
const socket = platform.compat.socket;
const net = platform.compat.net;
const address = platform.compat.dns_resolve;
const ngtcp2 = platform.bindings.quic;

const Output = wizdns.internals.ingress.quic.send_queue.Queue;
const route: wizdns.internals.ingress.quic.connection_routes.Lease = .{ .incarnation = 1, .generation = 1, .slot = 0, .owner = 0 };
const BoundSocket = struct {
    fd: socket.socket_t,
    addr: address.Address,

    fn init() !BoundSocket {
        const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
        errdefer socket.close(fd);
        var addr = address.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.bind(fd, addr.sockaddrConst(), addr.getOsSockLen());
        try socket.getsockname(fd, addr.sockaddrMut(), &addr.len);
        return .{ .fd = fd, .addr = addr };
    }
};

test "transport.quic: closed connection emits no pending control packets" {
    const receiver = try BoundSocket.init();
    defer socket.close(receiver.fd);
    var client = try clients.doq_client.DoqClient.init(std.testing.io, std.testing.allocator, .{
        .protocol = .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = receiver.addr.getPort(),
        .tls_config = .{ .insecure_skip_verify = true },
    });
    defer client.deinit();
    _ = try client.submitAsync(&.{ 0, 1 }, std.math.maxInt(u64));
    const output = try Output.create(std.testing.allocator, 2, 1);
    defer output.destroy();
    const Owner = struct {
        conn: *ngtcp2.Connection,
        sender: *Output.Endpoint,
        route: @TypeOf(route) = route,
        path_storage: ngtcp2.PathStorage,
        closed: bool = true,
        close_error: ?ngtcp2.c.ngtcp2_ccerr = null,
        pending_packet: runtime.PendingPacket = .{},

        pub fn markClosed(self: *@This()) void {
            self.closed = true;
        }
    };
    const conn = client.conn.?;
    var owner = Owner{ .conn = conn.conn.?, .sender = &output.endpoints[0], .path_storage = conn.path_storage };
    var remaining = runtime.SEND_PACKET_BUDGET;
    try std.testing.expectEqual(@as(usize, 0), try runtime.flushPacketsOnly(&owner, "test.quic", "DoQ", &remaining));
    owner.closed = false;
    remaining = 0;
    try std.testing.expectEqual(@as(usize, 0), try runtime.flushPacketsOnly(&owner, "test.quic", "DoQ", &remaining));
    var packet: [2048]u8 = undefined;
    try std.testing.expectError(error.WouldBlock, net.recv(receiver.fd, &packet, 0));
}

test "transport.quic: packet uses selected path instead of initial peer" {
    const initial = try BoundSocket.init();
    defer socket.close(initial.fd);
    const selected = try BoundSocket.init();
    defer socket.close(selected.fd);
    const sender = try BoundSocket.init();
    defer socket.close(sender.fd);

    const driver = try clients.doq_driver.DoqAsyncDriver.init(std.testing.io, std.testing.allocator, .{
        .protocol = .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = initial.addr.getPort(),
        .timeout_ms = 5000,
        .tls_config = .{ .server_name = "dns.example" },
    });
    defer driver.asDriver().deinit();
    const query = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 };
    const now = platform.compat.time.monotonicNs();
    try driver.asDriver().submit(.{
        .token = 1,
        .request_id = @splat('P'),
        .dns_query = &query,
        .deadline_ns = now + 5 * std.time.ns_per_s,
    }, std.testing.allocator);
    const output = try Output.create(std.testing.allocator, 2, 1);
    defer output.destroy();
    const SendOwner = struct {
        pending_packet: runtime.PendingPacket = .{},
        sender: *Output.Endpoint,
        route: @TypeOf(route) = route,
        conn: *ngtcp2.Connection,
    };
    var owner: SendOwner = .{
        .sender = &output.endpoints[0],
        .conn = driver.client.conn.?.conn.?,
    };
    var path: ngtcp2.PathStorage = undefined;
    ngtcp2.path_storage_zero(&path);
    ngtcp2.path_storage_init(&path, @ptrCast(&sender.addr.storage), @intCast(sender.addr.len), @ptrCast(&selected.addr.storage), @intCast(selected.addr.len), null);

    var remaining: usize = 1;
    try std.testing.expect(try runtime.sendPacket(&owner, &path.path, "selected path", ngtcp2.timestamp(), &remaining));
    try std.testing.expectEqual(@as(usize, 0), remaining);
    _ = output.flush(sender.fd);
    try net.waitReadable(selected.fd, 1000);
    var buffer: [64]u8 = undefined;
    const size = try net.recvfrom(selected.fd, &buffer, 0, null, null);
    try std.testing.expectEqualStrings("selected path", buffer[0..size]);

    try owner.pending_packet.store(&path.path, "retained");
    remaining = 1;
    try std.testing.expect(try runtime.flushBlockedPacket(&owner, &remaining));
    try std.testing.expectEqual(@as(usize, 0), remaining);
    try std.testing.expect(!owner.pending_packet.hasPending());
    _ = output.flush(sender.fd);
    try net.waitReadable(selected.fd, 1000);
    const retained_size = try net.recvfrom(selected.fd, &buffer, 0, null, null);
    try std.testing.expectEqualStrings("retained", buffer[0..retained_size]);
    // An empty retained slot must not consume another packet allowance.
    try std.testing.expect(try runtime.flushBlockedPacket(&owner, &remaining));
    try std.testing.expectEqual(@as(usize, 0), remaining);
}

test "transport.quic: pending datagram owns selected address and bytes until sent" {
    const receiver = try BoundSocket.init();
    defer socket.close(receiver.fd);
    const sender = try BoundSocket.init();
    defer socket.close(sender.fd);
    var path: ngtcp2.PathStorage = undefined;
    ngtcp2.path_storage_zero(&path);
    ngtcp2.path_storage_init(&path, @ptrCast(&sender.addr.storage), @intCast(sender.addr.len), @ptrCast(&receiver.addr.storage), @intCast(receiver.addr.len), null);
    var payload = [_]u8{ 1, 2, 3, 4 };
    const output = try Output.create(std.testing.allocator, 2, 1);
    defer output.destroy();
    var pending: runtime.PendingPacket = .{};
    try pending.store(&path.path, &payload);
    @memset(&payload, 0);
    @memset(std.mem.asBytes(&path), 0);
    try std.testing.expect(pending.hasPending());
    try std.testing.expect(try pending.send(&output.endpoints[0], route));
    try std.testing.expect(!pending.hasPending());
    _ = output.flush(sender.fd);
    try net.waitReadable(receiver.fd, 1000);
    var received: [64]u8 = undefined;
    const size = try net.recv(receiver.fd, &received, 0);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, received[0..size]);
    try std.testing.expect(try pending.send(&output.endpoints[0], route));
    try std.testing.expectError(error.WouldBlock, net.recv(receiver.fd, &received, 0));
}

test "transport.quic: rejected pending datagram leaves slot available" {
    var pending: runtime.PendingPacket = .{};
    var path: ngtcp2.PathStorage = undefined;
    ngtcp2.path_storage_zero(&path);
    try std.testing.expectError(error.InvalidPacketSize, pending.store(&path.path, ""));
    const oversized = @as([(ngtcp2.MAX_PKTLEN_IPV4 + 1)]u8, @splat(0));
    try std.testing.expectError(error.InvalidPacketSize, pending.store(&path.path, &oversized));
    try std.testing.expectError(error.InvalidAddress, pending.store(&path.path, "packet"));
    try std.testing.expect(!pending.hasPending());
}

test "transport.quic: native address lengths normalize before selected path and pending snapshots" {
    const valid = address.initIp4(.{ 127, 0, 0, 1 }, 53);
    var path: ngtcp2.PathStorage = undefined;
    ngtcp2.path_storage_zero(&path);
    try std.testing.expectError(error.InvalidAddress, ngtcp2.addressBytes(&path.path.remote));
    ngtcp2.path_storage_init(&path, null, 0, @ptrCast(&valid.storage), @intCast(valid.len), null);
    const bytes = try ngtcp2.addressBytes(&path.path.remote);
    try std.testing.expectEqual(valid.len, bytes.len);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&valid.storage)[0..valid.len], bytes);
    var pending: runtime.PendingPacket = .{};
    const invalid_lengths = [_]ngtcp2.c.socklen_t{ 0, @sizeOf(socket.sockaddr_storage) + 1, std.math.maxInt(ngtcp2.c.socklen_t) };
    for (invalid_lengths) |length| {
        path.path.remote.addrlen = length;
        try std.testing.expectError(error.InvalidAddress, ngtcp2.addressBytes(&path.path.remote));
        try std.testing.expectError(error.InvalidAddress, pending.store(&path.path, "packet"));
        try std.testing.expect(!pending.hasPending());
    }
    if (@import("builtin").os.tag == .windows) {
        path.path.remote.addrlen = -1;
        try std.testing.expectError(error.InvalidAddress, ngtcp2.addressBytes(&path.path.remote));
        try std.testing.expectError(error.InvalidAddress, pending.store(&path.path, "packet"));
        try std.testing.expect(!pending.hasPending());
    }
}
