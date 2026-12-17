// Real QUIC headers and authenticated Retry tokens preserve owner affinity before native connection creation.
const std = @import("std");
const wizdns = @import("wizdns");
const ti = wizdns.internals;
const q = wizdns.platform.bindings.quic;
const quic = ti.transport.quic.runtime;
const router = ti.ingress.quic.packet_router;
const Routes = ti.ingress.quic.connection_routes.Routes(u8);
const compat = wizdns.platform.compat;
const secret: [32]u8 = @splat(7);
fn initial(token: []const u8) [1200]u8 {
    var bytes: [1200]u8 = @splat(0);
    bytes[0] = 0xc0;
    std.mem.writeInt(u32, bytes[1..5], q.c.NGTCP2_PROTO_VER_V1, .big);
    bytes[5] = 8;
    @memset(bytes[6..14], 1);
    bytes[14] = 8;
    @memset(bytes[15..23], 2);
    const prefix: usize = if (token.len < 64) 1 else 2;
    if (prefix == 1) bytes[23] = @intCast(token.len) else std.mem.writeInt(u16, bytes[23..25], 0x4000 | @as(u16, @intCast(token.len)), .big);
    @memcpy(bytes[23 + prefix ..][0..token.len], token);
    const payload_start = 23 + prefix + token.len + 2;
    std.mem.writeInt(u16, bytes[payload_start - 2 ..][0..2], 0x4000 | @as(u16, @intCast(bytes.len - payload_start)), .big);
    return bytes;
}

test "QUIC router: retransmissions and short-header aliases reuse the first owner without consuming another connection" {
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    const routes = try Routes.create(std.testing.allocator, &capacity, 8);
    defer routes.destroy();
    const remote = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1);
    const sock = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(sock);
    var rr: usize = 2;
    const bytes = initial("");
    const first = (try router.route(routes, &secret, &rr, sock, &remote.storage, remote.len, &bytes)).?;
    try std.testing.expect(first.created);
    try std.testing.expectEqual(2, first.lease.owner);
    try std.testing.expectEqual(3, rr);
    const repeated = (try router.route(routes, &secret, &rr, sock, &remote.storage, remote.len, &bytes)).?;
    try std.testing.expect(!repeated.created);
    try std.testing.expectEqual(first.lease, repeated.lease);
    try std.testing.expectEqual(3, rr);
    var conn: u8 = 0;
    const alias: q.ConnectionID = .{ .datalen = quic.SERVER_CID_BYTES, .data = @splat(5) };
    try routes.commit(first.lease, &conn, quic.CidKey.fromCid(alias));
    var short: [1 + quic.SERVER_CID_BYTES]u8 = undefined;
    short[0] = 0x40;
    @memcpy(short[1..], alias.data[0..quic.SERVER_CID_BYTES]);
    try std.testing.expectEqual(first.lease, (try router.route(routes, &secret, &rr, sock, &remote.storage, remote.len, &short)).?.lease);
    try routes.retire(first.lease);
    try routes.release(first.lease);
    try std.testing.expect((try router.route(routes, &secret, &rr, sock, &remote.storage, remote.len, &short)) == null);
    try std.testing.expectEqual(0, capacity.active.load(.acquire));
}

test "QUIC router: authenticated Retry selects its owner and tampering acquires no connection" {
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    const routes = try Routes.create(std.testing.allocator, &capacity, 8);
    defer routes.destroy();
    const remote = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1);
    const sock = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(sock);
    var rr: usize = 2;
    const retry_cid: q.ConnectionID = .{ .datalen = 8, .data = @splat(1) };
    const original_cid: q.ConnectionID = .{ .datalen = 8, .data = @splat(9) };
    var token: [quic.MAX_RETRY_TOKEN_BYTES]u8 = undefined;
    const length = try quic.generateRetryToken(&secret, 7, &token, &remote.storage, remote.len, q.c.NGTCP2_PROTO_VER_V1, retry_cid, original_cid, q.timestamp());
    token[3] ^= 1;
    var bytes = initial(token[0..length]);
    try std.testing.expect((try router.route(routes, &secret, &rr, sock, &remote.storage, remote.len, &bytes)) == null);
    try std.testing.expectEqual(0, capacity.active.load(.acquire));
    token[3] ^= 1;
    bytes = initial(token[0..length]);
    const routed = (try router.route(routes, &secret, &rr, sock, &remote.storage, remote.len, &bytes)).?;
    try std.testing.expectEqual(7, routed.lease.owner);
    try std.testing.expectEqual(2, rr);
    try routes.release(routed.lease);
}

test "QUIC router: unsupported versions negotiate v1 on the socket owner without admission" {
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    const routes = try Routes.create(std.testing.allocator, &capacity, 8);
    defer routes.destroy();
    const sock = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(sock);
    var remote = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try compat.socket.bind(sock, remote.sockaddrConst(), remote.len);
    remote = try compat.dns_resolve.Address.fromSocket(sock);
    var rr: usize = 2;
    for ([_]u32{ 0xfaceface, q.c.NGTCP2_PROTO_VER_V2 }) |version| {
        var bytes = initial("");
        std.mem.writeInt(u32, bytes[1..5], version, .big);
        try std.testing.expect((try router.route(routes, &secret, &rr, sock, &remote.storage, remote.len, &bytes)) == null);
        try compat.net.waitReadable(sock, 1000);
        var response: [1200]u8 = undefined;
        const length = try compat.net.recv(sock, &response, 0);
        var ids: q.c.ngtcp2_version_cid = undefined;
        try std.testing.expectEqual(0, q.c.ngtcp2_pkt_decode_version_cid(&ids, &response, length, quic.SERVER_CID_BYTES));
        try std.testing.expectEqual(0, ids.version);
        try std.testing.expectEqualSlices(u8, bytes[15..23], ids.dcid[0..ids.dcidlen]);
        try std.testing.expectEqualSlices(u8, bytes[6..14], ids.scid[0..ids.scidlen]);
        try std.testing.expectEqual(q.c.NGTCP2_PROTO_VER_V1, std.mem.readInt(u32, response[length - 4 ..][0..4], .big));
    }
    try std.testing.expectEqual(0, capacity.active.load(.acquire));
    try std.testing.expectEqual(2, rr);
}
