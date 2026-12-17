// QUIC native callbacks publish bounded shared routes without replacing other connections or allocating.
const std = @import("std");
const wizdns = @import("wizdns");
const routing = wizdns.internals.ingress.quic.connection_routes;
const quic = wizdns.internals.transport.quic.runtime;
const ngtcp2 = wizdns.platform.bindings.quic;
const Capacity = wizdns.runtime.capacity.Capacity;
const Routes = routing.Routes(Conn);

const Conn = struct { routes: *Routes, route: routing.Lease };

fn cid(value: usize) ngtcp2.ConnectionID {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, @intCast(value), .big);
    var id: ngtcp2.ConnectionID = undefined;
    ngtcp2.cid_init(&id, &bytes, bytes.len);
    return id;
}
fn key(value: usize) quic.CidKey {
    return quic.CidKey.fromCid(cid(value));
}

test "QUIC registration: native callbacks retain Initial and recycle aliases without allocating" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var capacity: Capacity = .{ .limit = 1 };
    const routes = try Routes.create(failing.allocator(), &capacity, 1);
    defer routes.destroy();
    var conn: Conn = .{ .routes = routes, .route = (try routes.reserve(0, key(1))).lease };
    defer routes.release(conn.route) catch unreachable;
    defer routes.retire(conn.route) catch unreachable;
    try routes.commit(conn.route, &conn, key(2));
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    const generate = quic.getNewConnectionId2Callback(Conn);
    const remove = quic.removeConnectionIdCallback(Conn);
    var generated: ngtcp2.ConnectionID = undefined;
    var token: ngtcp2.c.ngtcp2_stateless_reset_token = undefined;
    for (2..quic.MAX_CONNECTION_IDS) |_| {
        try std.testing.expectEqual(0, generate(null, &generated, &token, quic.SERVER_CID_BYTES, &conn));
        try std.testing.expectEqual(conn.route, routes.lookup(quic.CidKey.fromCid(generated)).?);
    }
    var live = generated;
    try std.testing.expectEqual(ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE, generate(null, &generated, &token, quic.SERVER_CID_BYTES, &conn));
    try std.testing.expect(routes.lookup(quic.CidKey.fromCid(generated)) == null);
    var initial = cid(1);
    try std.testing.expectEqual(0, remove(null, &initial, &conn));
    try std.testing.expectEqual(conn.route, routes.lookup(key(1)).?);
    for (0..1024) |_| {
        try std.testing.expectEqual(0, remove(null, &live, &conn));
        try std.testing.expect(routes.lookup(quic.CidKey.fromCid(live)) == null);
        try std.testing.expectEqual(0, generate(null, &generated, &token, quic.SERVER_CID_BYTES, &conn));
        live = generated;
        try std.testing.expectEqual(quic.MAX_CONNECTION_IDS, routes.snapshot().keys);
    }
    try std.testing.expect(!failing.has_induced_failure);
}

test "QUIC registration: one owner borrows all listener slots and aliases across repeated reuse" {
    const count = 257;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var capacity: Capacity = .{ .limit = count };
    const routes = try Routes.create(failing.allocator(), &capacity, 8);
    defer routes.destroy();
    var connections: [count]Conn = undefined;
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (0..4) |_| {
        for (&connections, 0..) |*conn, index| {
            const base = index * quic.MAX_CONNECTION_IDS;
            conn.* = .{ .routes = routes, .route = (try routes.reserve(7, key(base))).lease };
            try routes.commit(conn.route, conn, key(base + 1));
            for (2..quic.MAX_CONNECTION_IDS) |alias| {
                try routes.add(conn.route, key(base + alias));
                try std.testing.expectEqual(conn.route, routes.lookup(key(base + alias)).?);
            }
        }
        try std.testing.expectEqual(count * quic.MAX_CONNECTION_IDS, routes.snapshot().keys);
        var it = routes.owners[7].iterator();
        var seen: usize = 0;
        while (it.next()) |conn| {
            try std.testing.expect(routes.owners[0].resolve(conn.route) == null);
            try routes.retire(conn.route);
            try routes.release(conn.route);
            seen += 1;
        }
        try std.testing.expectEqual(count, seen);
        try std.testing.expectEqual(0, routes.snapshot().used);
    }
    try std.testing.expect(!failing.has_induced_failure);
}

test "QUIC registration: failed publication preserves bootstrap aliases until native teardown" {
    var capacity: Capacity = .{ .limit = 2 };
    const routes = try Routes.create(std.testing.allocator, &capacity, 2);
    defer routes.destroy();
    const existing = (try routes.reserve(1, key(21))).lease;
    defer routes.release(existing) catch unreachable;
    var conn: Conn = .{ .routes = routes, .route = (try routes.reserve(0, key(1))).lease };
    for (2..quic.MAX_CONNECTION_IDS + 1) |value| try routes.add(conn.route, key(value));
    try std.testing.expectError(error.CapacityExceeded, routes.commit(conn.route, &conn, key(22)));
    try std.testing.expectError(error.DuplicateConnectionId, routes.add(conn.route, key(21)));
    try std.testing.expectEqual(existing, routes.lookup(key(21)).?);
    try std.testing.expectEqual(quic.MAX_CONNECTION_IDS + 1, routes.snapshot().keys);
    try routes.retire(conn.route);
    try std.testing.expectEqual(1, routes.snapshot().keys);
    try std.testing.expectEqual(2, capacity.active.load(.acquire));
    try routes.release(conn.route);
}
