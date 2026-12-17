// Shared QUIC snapshots retire on socket success; failures stay reserved through owner consumption.
const std = @import("std");
const wizdns = @import("wizdns");
const Queue = wizdns.internals.ingress.quic.send_queue.Queue;
const Lease = wizdns.internals.ingress.quic.connection_routes.Lease;
const address = wizdns.platform.compat.dns_resolve;
const lease: Lease = .{ .incarnation = 1, .generation = 1, .slot = 0, .owner = 7 };

fn prepare(allocator: std.mem.Allocator) !void {
    const queue = try Queue.create(allocator, 257, 8);
    defer queue.destroy();
}
test "QUIC send queue: preparation rolls back every allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, prepare, .{});
    try std.testing.expectError(error.InvalidCapacity, Queue.create(std.testing.allocator, 0, 1));
    try std.testing.expectError(error.InvalidCapacity, Queue.create(std.testing.allocator, 1, 0));
}
test "QUIC send queue: socket notification follows pending empty transitions across owners" {
    const Loop = wizdns.internals.ingress.quic.connection_owner.Loop;
    var owner = try Loop.init(std.testing.allocator, 1, 1);
    defer owner.deinit();
    const queue = try Queue.create(std.testing.allocator, 3, 8);
    defer queue.destroy();
    queue.waker = &owner;
    const remote = address.initIp4(.{ 127, 0, 0, 1 }, 1);
    var other = lease;
    other.owner = 0;
    try std.testing.expect(try queue.endpoints[7].send(lease, &remote.storage, remote.len, "first"));
    try std.testing.expect(try owner.wait(-1));
    try std.testing.expect(try queue.endpoints[0].send(other, &remote.storage, remote.len, "queued"));
    const redundant = try owner.wait(0);
    _ = queue.next().?;
    queue.finish(null);
    _ = queue.next().?;
    try std.testing.expect(try queue.endpoints[7].send(lease, &remote.storage, remote.len, "new batch"));
    try std.testing.expect(try owner.wait(-1));
    queue.finish(null);
    _ = queue.next().?;
    queue.finish(null);
    try std.testing.expect(!queue.hasPending());
    try std.testing.expectEqual(0, queue.usedCount());
    try std.testing.expect(!redundant);
}
test "QUIC send queue: snapshot keeps selected address bytes and identity until its owner consumes the outcome" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const queue = try Queue.create(failing.allocator(), 1, 8);
    defer queue.destroy();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var remote = address.initIp4(.{ 127, 0, 0, 1 }, 12345);
    var bytes: [4]u8 = .{ 1, 2, 3, 4 };
    const endpoint = &queue.endpoints[7];
    try std.testing.expect(try endpoint.send(lease, &remote.storage, remote.len, &bytes));
    @memset(&bytes, 0);
    remote = address.initIp4(.{ 127, 0, 0, 2 }, 12);
    const packet = queue.next().?;
    try std.testing.expect(queue.next().? == packet);
    try std.testing.expectEqual(lease, packet.route);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, packet.bytes[0..packet.len]);
    try std.testing.expectEqual(12345, (wizdns.platform.compat.dns_resolve.Address{ .storage = packet.remote, .len = packet.remote_len }).getPort());
    try std.testing.expect(!try endpoint.send(lease, &remote.storage, remote.len, "full"));
    queue.finish(error.NetworkUnreachable);
    try std.testing.expect(!queue.hasPending());
    try std.testing.expect(endpoint.hasOutstanding() and endpoint.hasFailures());
    const receipt = endpoint.takeFailure().?;
    try std.testing.expect(receipt == packet);
    try std.testing.expectEqual(error.NetworkUnreachable, receipt.failure);
    try std.testing.expect(!try endpoint.send(lease, &remote.storage, remote.len, "held"));
    endpoint.release(receipt);
    try std.testing.expect(!endpoint.hasOutstanding());
    try std.testing.expect(!endpoint.blocked);
    try std.testing.expect(try endpoint.send(lease, &remote.storage, remote.len, "reuse"));
    try std.testing.expect(queue.next().? == packet);
    queue.finish(null);
    try std.testing.expect(endpoint.takeFailure() == null);
    try std.testing.expect(!failing.has_induced_failure);
}
test "QUIC send queue: one owner uses the entire shared pool and stop drains successful snapshots without receipts" {
    const queue = try Queue.create(std.testing.allocator, 257, 8);
    defer queue.destroy();
    const remote = address.initIp4(.{ 127, 0, 0, 1 }, 1);
    const endpoint = &queue.endpoints[7];
    try std.testing.expectError(error.InvalidOwner, queue.endpoints[0].send(lease, &remote.storage, remote.len, "foreign"));
    try std.testing.expectError(error.InvalidPacketSize, endpoint.send(lease, &remote.storage, remote.len, ""));
    try std.testing.expectError(error.InvalidAddress, endpoint.send(lease, &remote.storage, 0, "address"));
    for (0..257) |_| try std.testing.expect(try endpoint.send(lease, &remote.storage, remote.len, "packet"));
    try std.testing.expect(!try endpoint.send(lease, &remote.storage, remote.len, "full"));
    queue.requestStop();
    try std.testing.expectError(error.Stopping, endpoint.send(lease, &remote.storage, remote.len, "stopped"));
    for (0..257) |_| {
        try std.testing.expectEqual(lease, queue.next().?.route);
        queue.finish(null);
    }
    try std.testing.expect(endpoint.takeFailure() == null);
    try std.testing.expectEqual(0, queue.usedCount());
}

test "QUIC send queue: returned storage wakes blocked owners only after receipt consumption" {
    const Loop = wizdns.internals.ingress.quic.connection_owner.Loop;
    var first = try Loop.init(std.testing.allocator, 1, 1);
    defer first.deinit();
    var blocked = try Loop.init(std.testing.allocator, 1, 1);
    defer blocked.deinit();
    const queue = try Queue.create(std.testing.allocator, 1, 8);
    defer queue.destroy();
    queue.endpoints[7].waker = &first;
    queue.endpoints[0].waker = &blocked;
    const remote = address.initIp4(.{ 127, 0, 0, 1 }, 1);
    try std.testing.expect(try queue.endpoints[7].send(lease, &remote.storage, remote.len, "held"));
    var other = lease;
    other.owner = 0;
    try std.testing.expect(!try queue.endpoints[0].send(other, &remote.storage, remote.len, "blocked"));
    _ = queue.next().?;
    queue.finish(error.NetworkUnreachable);
    try std.testing.expect(try first.wait(-1));
    try std.testing.expect(!try blocked.wait(0));
    const packet = queue.endpoints[7].takeFailure().?;
    queue.endpoints[7].release(packet);
    try std.testing.expect(try blocked.wait(-1));
    try std.testing.expect(try queue.endpoints[0].send(other, &remote.storage, remote.len, "available"));
    _ = queue.next().?;
    queue.finish(null);
    try std.testing.expect(queue.endpoints[0].takeFailure() == null);
}

test "QUIC send queue: socket failure returns each snapshot to its own owner" {
    const socket = wizdns.platform.compat.socket;
    const queue = try Queue.create(std.testing.allocator, 2, 8);
    defer queue.destroy();
    const remote = address.initIp4(.{ 127, 0, 0, 1 }, 1);
    const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    socket.close(fd);
    try std.testing.expect(try queue.endpoints[7].send(lease, &remote.storage, remote.len, "first"));
    var other = lease;
    other.owner = 0;
    try std.testing.expect(try queue.endpoints[0].send(other, &remote.storage, remote.len, "second"));
    try std.testing.expect(!queue.flush(fd));
    for ([_]usize{ 0, 7 }) |id| {
        const packet = queue.endpoints[id].takeFailure().?;
        try std.testing.expect(packet.failure != error.WouldBlock and packet.failure != error.Interrupted);
        try std.testing.expectEqual(id, packet.route.owner);
        queue.endpoints[id].release(packet);
    }
    try std.testing.expectEqual(0, queue.usedCount());
}

test "QUIC send queue: concurrent publishers and receipt consumers share stable slots" {
    const Loop = wizdns.internals.ingress.quic.connection_owner.Loop;
    const Worker = struct {
        endpoint: *Queue.Endpoint,
        loop: *Loop,
        start: *std.Io.Event,
        abort: *std.atomic.Value(bool),
        errors: usize = 0,
        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            if (self.abort.load(.acquire)) return;
            const remote = address.initIp4(.{ 127, 0, 0, 1 }, 1);
            for (0..200) |turn| {
                const route: Lease = .{ .incarnation = 1, .generation = turn + 1, .slot = self.endpoint.id, .owner = self.endpoint.id };
                var bytes: [4]u8 = undefined;
                std.mem.writeInt(u32, &bytes, self.endpoint.id + 1, .big);
                while (!(self.endpoint.send(route, &remote.storage, remote.len, &bytes) catch unreachable)) {
                    self.consume();
                    _ = self.loop.wait(-1) catch unreachable;
                }
                @memset(&bytes, 0);
            }
            self.endpoint.requestStop();
            while (self.endpoint.hasOutstanding()) {
                self.consume();
                if (self.endpoint.hasOutstanding()) _ = self.loop.wait(-1) catch unreachable;
            }
        }
        fn consume(self: *@This()) void {
            while (self.endpoint.takeFailure()) |packet| {
                std.debug.assert(packet.route.owner == self.endpoint.id and packet.route.generation % 2 == 1);
                std.debug.assert(packet.failure == error.NetworkUnreachable);
                self.errors += 1;
                self.endpoint.release(packet);
            }
        }
    };
    var socket_loop = try Loop.init(std.testing.allocator, 1, 1);
    defer socket_loop.deinit();
    const queue = try Queue.create(std.testing.allocator, 4, 4);
    defer queue.destroy();
    queue.waker = &socket_loop;
    var loops: [4]Loop = undefined;
    var prepared: usize = 0;
    defer for (loops[0..prepared]) |*loop| loop.deinit();
    for (&loops, queue.endpoints) |*loop, *endpoint| {
        loop.* = try Loop.init(std.testing.allocator, 1, 1);
        prepared += 1;
        endpoint.waker = loop;
    }
    var start: std.Io.Event = .unset;
    var abort: std.atomic.Value(bool) = .init(false);
    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    var initialized: usize = 0;
    errdefer {
        abort.store(true, .release);
        start.set(std.testing.io);
        for (threads[0..initialized]) |thread| thread.join();
    }
    for (&workers, &threads, &loops, queue.endpoints) |*worker, *thread, *loop, *endpoint| {
        worker.* = .{ .endpoint = endpoint, .loop = loop, .start = &start, .abort = &abort };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        initialized += 1;
    }
    start.set(std.testing.io);
    var received: usize = 0;
    while (received != 800) {
        while (queue.next()) |packet| {
            try std.testing.expectEqual(packet.route.owner + 1, std.mem.readInt(u32, packet.bytes[0..4], .big));
            queue.finish(if (packet.route.generation % 2 == 1) error.NetworkUnreachable else null);
            received += 1;
        }
        if (received != 800) _ = socket_loop.wait(-1) catch unreachable;
    }
    for (threads) |thread| thread.join();
    initialized = 0;
    for (workers) |worker| try std.testing.expectEqual(100, worker.errors);
    try std.testing.expectEqual(0, queue.usedCount());
}

test "QUIC send queue: success avoids owner receipts and wakes a draining owner only at its final send" {
    const Loop = wizdns.internals.ingress.quic.connection_owner.Loop;
    var owner = try Loop.init(std.testing.allocator, 1, 1);
    defer owner.deinit();
    const queue = try Queue.create(std.testing.allocator, 2, 8);
    defer queue.destroy();
    const endpoint = &queue.endpoints[7];
    endpoint.waker = &owner;
    const remote = address.initIp4(.{ 127, 0, 0, 1 }, 1);
    try std.testing.expect(try endpoint.send(lease, &remote.storage, remote.len, "success"));
    _ = queue.next().?;
    queue.finish(null);
    try std.testing.expectEqual(0, queue.usedCount());
    try std.testing.expect(endpoint.takeFailure() == null);
    try std.testing.expect(!try owner.wait(0));
    for (0..2) |_| try std.testing.expect(try endpoint.send(lease, &remote.storage, remote.len, "drain"));
    endpoint.requestStop();
    try std.testing.expectError(error.Stopping, endpoint.send(lease, &remote.storage, remote.len, "closed publisher"));
    _ = queue.next().?;
    queue.finish(null);
    try std.testing.expect(endpoint.hasOutstanding());
    try std.testing.expect(!try owner.wait(0));
    _ = queue.next().?;
    queue.finish(null);
    try std.testing.expect(try owner.wait(-1));
    try std.testing.expect(!endpoint.hasOutstanding());
    try std.testing.expect(endpoint.takeFailure() == null);
}
