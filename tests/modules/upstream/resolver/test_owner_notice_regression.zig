// Resolver notifications live in stable records and revoke without allocating or retaining stale snapshots.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Owner = wizdns.internals.upstream.resolver.socket_owner.Owner;
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;

const lane_count = 257;

test "resolver notices: lane cardinality is independent of sockets and refreshed causes yield to the next wait" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var owner = try Owner.init(failing.allocator(), lane_count, 1, null);
    defer owner.deinit(failing.allocator());
    try std.testing.expectEqual(lane_count, owner.lanes.len);
    try std.testing.expectEqual(lane_count + 1, owner.loop.objects.len);
    try std.testing.expectEqual(1, owner.loop.watches.len);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (0..lane_count) |index| try owner.refreshLane(index, 0, true);
    _ = try owner.wait(0);
    try std.testing.expectEqual(lane_count, owner.ready_lanes.len);
    for ([_]usize{ 0, 128, 256 }) |index| {
        try owner.refreshLane(index, null, false);
        try owner.refreshLane(index, null, true);
    }
    try std.testing.expectEqual(lane_count - 3, owner.ready_lanes.len);
    var seen: [lane_count]bool = @splat(false);
    while (owner.nextLane()) |ready| {
        try std.testing.expect(!seen[ready.index]);
        seen[ready.index] = true;
        try std.testing.expect(ready.timer and ready.work);
        try owner.refreshLane(ready.index, 0, true);
    }
    for (seen, 0..) |value, index| try std.testing.expectEqual(index != 0 and index != 128 and index != 256, value);
    _ = try owner.wait(0);
    try std.testing.expectEqual(lane_count, owner.ready_lanes.len);
    seen = @splat(false);
    while (owner.nextLane()) |ready| {
        try std.testing.expect(!seen[ready.index]);
        seen[ready.index] = true;
        try std.testing.expect(ready.work);
        try std.testing.expectEqual(ready.index != 0 and ready.index != 128 and ready.index != 256, ready.timer);
        try owner.refreshLane(ready.index, 0, true);
    }
    _ = try owner.wait(0);
    owner.clearLanes();
    try std.testing.expectEqual(0, owner.ready_lanes.len);
    try std.testing.expectEqual(0, owner.loop.object_count);
    try std.testing.expect(!failing.has_induced_failure);
}

test "resolver notices: socket cancellation and direct consumption unlink head middle and tail before retirement" {
    const count = 17;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var owner = try Owner.init(failing.allocator(), count, count, null);
    defer owner.deinit(failing.allocator());
    var peers: [count]compat.socket.socket_t = undefined;
    var initialized: usize = 0;
    defer for (peers[0..initialized]) |peer| compat.socket.close(peer);
    for (&peers, 0..) |*peer, index| {
        const pair = try TcpPair.init();
        owner.refreshSockets(index, .{ .fd = pair.local, .interest = .{ .read = true } }, false) catch |err| {
            if (owner.loop.objectForSocket(pair.local) == null) compat.socket.close(pair.local);
            compat.socket.close(pair.peer);
            return err;
        };
        peer.* = pair.peer;
        initialized += 1;
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    // Enabling read interest queues a real owner resume cause without waiting for network data.
    _ = try owner.wait(0);
    try std.testing.expectEqual(count, owner.ready_sockets.len);
    const direct = owner.takeSocket(8) orelse return error.MissingResume;
    try std.testing.expect(direct.readable);
    for ([_]usize{ 0, 16 }) |index| try owner.refreshSockets(index, null, false);
    const queued = owner.lanes[7].sockets.?;
    const sink = owner.sink();
    try std.testing.expect(sink.retire_fn(sink.context, queued.fd));
    try std.testing.expectEqual(count - 4, owner.ready_sockets.len);
    var seen: [count]bool = @splat(false);
    while (owner.nextSocket()) |ready| {
        try std.testing.expect(!seen[ready.index]);
        seen[ready.index] = true;
        try std.testing.expect(ready.ready.readable);
    }
    for (seen, 0..) |value, index| try std.testing.expectEqual(index != 0 and index != 7 and index != 8 and index != 16, value);
    for (0..count) |index| {
        const fd = owner.lanes[index].sockets orelse continue;
        try std.testing.expect(sink.retire_fn(sink.context, fd.fd));
    }
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextSocket() == null);
    try std.testing.expectEqual(0, owner.ready_sockets.len);
    try std.testing.expect(!failing.has_induced_failure);
}

fn initialize(allocator: std.mem.Allocator) !void {
    var owner = try Owner.init(allocator, lane_count, 1, null);
    defer owner.deinit(allocator);
}

test "resolver notices: preparing independent lane and socket storage rolls back every allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initialize, .{});
    try std.testing.expectError(error.InvalidCapacity, Owner.init(std.testing.allocator, 0, 1, null));
    try std.testing.expectError(error.InvalidCapacity, Owner.init(std.testing.allocator, 1, 0, null));
    try std.testing.expectError(error.Overflow, Owner.init(std.testing.allocator, std.math.maxInt(usize), 1, null));
}
