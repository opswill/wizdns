// The socket owner authenticates unknown Initials and publishes only stable connection identities.
const platform = @import("../../platform/mod.zig");
const quic = @import("../../transport/quic/runtime.zig");
const ngtcp2 = platform.bindings.quic;
const socket = platform.compat.socket;

pub fn route(routes: anytype, secret: *const [32]u8, rr: *usize, sock: socket.socket_t, remote: *const socket.sockaddr_storage, remote_len: socket.socklen_t, bytes: []const u8) !?@TypeOf(routes.*).Reservation {
    var ids: ngtcp2.c.ngtcp2_version_cid = undefined;
    const decoded = ngtcp2.c.ngtcp2_pkt_decode_version_cid(&ids, bytes.ptr, bytes.len, quic.SERVER_CID_BYTES);
    if (decoded == ngtcp2.c.NGTCP2_ERR_VERSION_NEGOTIATION or (decoded == 0 and ids.version != 0 and ids.version != ngtcp2.c.NGTCP2_PROTO_VER_V1)) {
        if (bytes.len < ngtcp2.c.NGTCP2_MAX_UDP_PAYLOAD_SIZE) return null;
        // Server bootstrap selects v1; unsupported versions never acquire a connection lease.
        var out: [ngtcp2.MAX_PKTLEN_IPV4]u8 = undefined;
        const packet = quic.writeVersionNegotiation(&out, ids.scid[0..ids.scidlen], ids.dcid[0..ids.dcidlen]) catch return null;
        _ = platform.compat.net.sendmsgTo(sock, packet, 0, @ptrCast(remote), remote_len) catch {};
        return null;
    }
    if (decoded != 0 or (bytes[0] & 0x80 != 0 and ids.version == 0)) return null;
    var cid: ngtcp2.ConnectionID = undefined;
    ngtcp2.cid_init(&cid, ids.dcid, ids.dcidlen);
    const key = quic.CidKey.fromCid(cid);
    if (routes.lookup(key)) |lease| return .{ .lease = lease, .created = false };
    var hd: ngtcp2.c.ngtcp2_pkt_hd = undefined;
    if (ngtcp2.c.ngtcp2_accept(&hd, bytes.ptr, bytes.len) != 0 or hd.type != ngtcp2.c.NGTCP2_PKT_INITIAL) return null;
    const owner: u32 = if (hd.tokenlen != 0)
        (quic.verifyRetryToken(secret, routes.owners.len, hd.token[0..hd.tokenlen], remote, remote_len, hd.version, hd.dcid, ngtcp2.timestamp()) catch return null).owner
    else
        @intCast(rr.*);
    const reservation = try routes.reserve(owner, key);
    if (reservation.created and hd.tokenlen == 0) rr.* = (rr.* + 1) % routes.owners.len;
    return reservation;
}
