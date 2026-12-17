// Shared QUIC routes coalesce Initials and gate connection pointers through owner, incarnation and generation.
const std = @import("std");
const wizdns = @import("wizdns");
const quic = wizdns.internals.transport.quic.runtime;
const registry = wizdns.internals.ingress.quic.connection_routes;
const Capacity = wizdns.runtime.capacity.Capacity;
const Conn = struct { id: usize };
const Routes = registry.Routes(Conn);

fn key(number: u32) quic.CidKey {
    var cid: wizdns.platform.bindings.quic.ConnectionID = .{ .datalen = 4, .data = @splat(0) };
    std.mem.writeInt(u32, cid.data[0..4], number, .big);
    return quic.CidKey.fromCid(cid);
}

test "QUIC routes: Initial duplicates coalesce before creation and preserve ownership through aliases and retirement" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var capacity: Capacity = .{ .limit = 2 };
    const routes = try Routes.create(failing.allocator(), &capacity, 8);
    defer routes.destroy();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    const first = try routes.reserve(6, key(1));
    try std.testing.expect(first.created);
    try std.testing.expectEqual(1, capacity.active.load(.acquire));
    const repeated = try routes.reserve(3, key(1));
    try std.testing.expect(!repeated.created);
    try std.testing.expectEqualDeep(first.lease, repeated.lease);
    try std.testing.expectEqual(1, capacity.active.load(.acquire));
    try std.testing.expect(routes.owners[3].resolve(first.lease) == null);
    try std.testing.expect(routes.owners[6].resolve(first.lease).? == .pending);
    try routes.add(first.lease, key(2));
    var connection: Conn = .{ .id = 17 };
    try routes.commit(first.lease, &connection, key(3));
    try std.testing.expect(routes.owners[6].resolve(first.lease).?.live == &connection);
    try std.testing.expectEqualDeep(first.lease, routes.lookup(key(2)).?);
    try std.testing.expectError(error.RouteStillLive, routes.release(first.lease));
    const second = try routes.reserve(0, key(4));
    try std.testing.expectError(error.DuplicateConnectionId, routes.add(second.lease, key(2)));
    try std.testing.expectError(error.CapacityExceeded, routes.reserve(1, key(5)));
    try std.testing.expectEqual(2, capacity.active.load(.acquire));
    routes.remove(first.lease, key(1));
    try std.testing.expectEqualDeep(first.lease, routes.lookup(key(1)).?);
    routes.remove(first.lease, key(2));
    try std.testing.expect(routes.lookup(key(2)) == null);
    try routes.retire(first.lease);
    try std.testing.expect(routes.lookup(key(1)) == null);
    try std.testing.expect(routes.owners[6].resolve(first.lease).? == .retiring);
    try std.testing.expectEqual(2, capacity.active.load(.acquire));
    try routes.release(first.lease);
    try std.testing.expect(routes.owners[6].resolve(first.lease) == null);
    const reused = try routes.reserve(7, key(2));
    try std.testing.expectEqual(first.lease.slot, reused.lease.slot);
    try std.testing.expect(first.lease.generation != reused.lease.generation);
    routes.remove(first.lease, key(2));
    try std.testing.expectEqualDeep(reused.lease, routes.lookup(key(2)).?);
    try std.testing.expectError(error.InvalidRoute, routes.release(first.lease));
    try routes.release(reused.lease);
    try routes.release(second.lease);
    try std.testing.expectEqual(0, capacity.active.load(.acquire));
    try std.testing.expectEqual(0, routes.snapshot().keys);
    try std.testing.expect(!failing.has_induced_failure);
}

fn initialize(a: std.mem.Allocator) !void {
    var capacity: Capacity = .{ .limit = 257 };
    const routes = try Routes.create(a, &capacity, 8);
    defer routes.destroy();
    const route = try routes.reserve(0, key(1));
    try routes.release(route.lease);
}

test "QUIC routes: every preparation failure rolls back and domain incarnation rejects foreign handles" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initialize, .{});
    var first_capacity: Capacity = .{ .limit = 1 };
    var second_capacity: Capacity = .{ .limit = 1 };
    const first = try Routes.create(std.testing.allocator, &first_capacity, 1);
    defer first.destroy();
    const second = try Routes.create(std.testing.allocator, &second_capacity, 1);
    defer second.destroy();
    const a = try first.reserve(0, key(1));
    const b = try second.reserve(0, key(1));
    try std.testing.expect(second.owners[0].resolve(a.lease) == null);
    try std.testing.expectError(error.InvalidRoute, second.add(a.lease, key(2)));
    try std.testing.expectError(error.InvalidOwner, second.reserve(1, key(2)));
    try second.release(b.lease);
    try first.release(a.lease);
}

test "QUIC routes: shared capacity includes other transports and pending stop cleanup leaves other owners intact" {
    var capacity: Capacity = .{ .limit = 3 };
    try std.testing.expect(capacity.tryAcquire());
    const routes = try Routes.create(std.testing.allocator, &capacity, 2);
    defer routes.destroy();
    const pending = try routes.reserve(0, key(1));
    const active = try routes.reserve(1, key(2));
    var connection: Conn = .{ .id = 1 };
    try routes.commit(active.lease, &connection, key(3));
    try std.testing.expectError(error.ConnectionLimit, routes.reserve(1, key(4)));
    routes.requestStop();
    try std.testing.expectError(error.Stopping, routes.reserve(1, key(4)));
    routes.owners[0].clearPending();
    try std.testing.expect(routes.lookup(key(1)) == null);
    try std.testing.expect(routes.owners[0].resolve(pending.lease) == null);
    var it = routes.owners[1].iterator();
    try std.testing.expect(it.next().? == &connection);
    try std.testing.expect(it.next() == null);
    try routes.retire(active.lease);
    try routes.release(active.lease);
    try std.testing.expectEqual(1, capacity.active.load(.acquire));
    capacity.release();
}

test "QUIC routes: concurrent Initial reservations acquire one qualification and preserve the winning owner" {
    const Worker = struct {
        routes: *Routes,
        start: *std.Io.Event,
        id: u32,
        reservation: Routes.Reservation = undefined,
        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            self.reservation = self.routes.reserve(self.id, key(1)) catch unreachable;
        }
    };
    var capacity: Capacity = .{ .limit = 1 };
    const routes = try Routes.create(std.testing.allocator, &capacity, 8);
    defer routes.destroy();
    var start: std.Io.Event = .unset;
    var workers: [8]Worker = undefined;
    var threads: [8]std.Thread = undefined;
    var initialized: usize = 0;
    errdefer {
        start.set(std.testing.io);
        for (threads[0..initialized]) |thread| thread.join();
        routes.requestStop();
        for (routes.owners) |*owner| owner.clearPending();
    }
    for (&workers, &threads, 0..) |*worker, *thread, id| {
        worker.* = .{ .routes = routes, .start = &start, .id = @intCast(id) };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        initialized += 1;
    }
    start.set(std.testing.io);
    for (threads) |thread| thread.join();
    initialized = 0;
    const lease = workers[0].reservation.lease;
    var created: usize = 0;
    for (workers) |worker| {
        try std.testing.expectEqual(lease, worker.reservation.lease);
        created += @intFromBool(worker.reservation.created);
    }
    try std.testing.expectEqual(1, created);
    try std.testing.expectEqual(1, capacity.active.load(.acquire));
    try routes.release(lease);
}

test "QUIC routes: connection owners publish rotate and retire while sharing bounded storage" {
    const Worker = struct {
        routes: *Routes,
        start: *std.Io.Event,
        id: u32,
        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            for (0..500) |iteration| {
                const initial = key(self.id * 10000 + @as(u32, @intCast(iteration)) * 2);
                const alias = key(self.id * 10000 + @as(u32, @intCast(iteration)) * 2 + 1);
                const lease = (self.routes.reserve(self.id, initial) catch unreachable).lease;
                var conn: Conn = .{ .id = self.id };
                self.routes.commit(lease, &conn, initial) catch unreachable;
                self.routes.add(lease, alias) catch unreachable;
                std.debug.assert(std.meta.eql(lease, self.routes.lookup(alias).?));
                std.debug.assert(self.routes.owners[self.id].resolve(lease).?.live == &conn);
                std.debug.assert(self.routes.owners[(self.id + 1) % 4].resolve(lease) == null);
                self.routes.remove(lease, alias);
                std.debug.assert(self.routes.lookup(alias) == null);
                self.routes.retire(lease) catch unreachable;
                std.debug.assert(self.routes.lookup(initial) == null);
                self.routes.release(lease) catch unreachable;
                std.debug.assert(self.routes.owners[self.id].resolve(lease) == null);
            }
        }
    };
    var capacity: Capacity = .{ .limit = 4 };
    const routes = try Routes.create(std.testing.allocator, &capacity, 4);
    defer routes.destroy();
    var start: std.Io.Event = .unset;
    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    var initialized: usize = 0;
    errdefer {
        start.set(std.testing.io);
        for (threads[0..initialized]) |thread| thread.join();
    }
    for (&workers, &threads, 0..) |*worker, *thread, id| {
        worker.* = .{ .routes = routes, .start = &start, .id = @intCast(id) };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        initialized += 1;
    }
    start.set(std.testing.io);
    for (threads) |thread| thread.join();
    initialized = 0;
    try std.testing.expectEqual(0, routes.snapshot().used);
    try std.testing.expectEqual(0, routes.snapshot().keys);
    try std.testing.expectEqual(0, capacity.active.load(.acquire));
}
