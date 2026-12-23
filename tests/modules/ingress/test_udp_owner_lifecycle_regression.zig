// UDP owner initialization and thread-start rollback release all shared and native storage.
const std = @import("std");
const wizdns = @import("wizdns");
const owners = wizdns.internals.ingress.udp_query_owner;
const Runtime = wizdns.internals.runtime.listener.datagram_runtime.Runtime;

fn initialize(allocator: std.mem.Allocator, threaded: bool) !void {
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 8 };
    var runtime = Runtime.init(allocator, &connections);
    runtime.configureAdmissionBudget(&capacity, 1);
    var loop = try owners.Loop.init(allocator, 1, 1);
    defer loop.deinit();
    var incoming = try owners.Packets.Storage.init(allocator, 1);
    defer incoming.deinit();
    var completions = try owners.Completions.Storage.init(allocator, 1);
    defer completions.deinit();
    var output_storage = try owners.Packets.Storage.init(allocator, 1);
    defer output_storage.deinit();
    var output = owners.Packets.init(&output_storage);
    defer output.deinit();
    var dispatcher: wizdns.query.Dispatcher = undefined;
    var owner: owners.Owner = undefined;
    var notifications: wizdns.internals.runtime.listener.datagram_socket.ReceiveNotifications = .{};
    try owner.init(&runtime, &dispatcher, "allocation", 0, &incoming, &completions, &output, &loop, &notifications, threaded);
    defer owner.deinit();
    try owner.start();
    owner.requestStop();
    if (!threaded) owner.process();
}

test "UDP owners roll back every initialization allocation for inline and threaded execution" {
    for ([_]bool{ false, true }) |threaded| try std.testing.checkAllAllocationFailures(std.testing.allocator, initialize, .{threaded});
}

fn startStoppedListener(allocator: std.mem.Allocator) !void {
    var stop: wizdns.internals.runtime.stop_source.Source = .{};
    defer stop.deinit();
    stop.stop();
    var latch = try wizdns.runtime.startup_latch.StartupLatch.init();
    defer latch.deinit();
    var queries: wizdns.runtime.capacity.Capacity = .{ .limit = 8 };
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 8 };
    var context: wizdns.internals.runtime.listener.lifecycle.Context = .{
        .startup_latch = &latch,
        .stop_source = &stop,
        .queries = &queries,
        .connections = &connections,
        .report_query_capacity = true,
    };
    var dispatcher: wizdns.query.Dispatcher = undefined;
    const addr = wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try wizdns.ingress.udp.run(addr, &dispatcher, "rollback", &context, .{ .workers = 2, .capacity = 8 }, allocator);
    try std.testing.expectEqual(1, latch.ready_count.load(.acquire));
}

test "UDP listener rolls back partial socket owner initialization" {
    try wizdns.platform.compat.signal.init();
    defer wizdns.platform.compat.signal.deinit();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, startStoppedListener, .{});
}

test "UDP datagram pool releaseList returns an entire batch for reuse" {
    var pool = try owners.Pool.init(std.testing.allocator, 4);
    defer pool.deinit();

    var leased: [4]*owners.Packet = undefined;
    for (&leased) |*slot| slot.* = pool.acquire().?;
    try std.testing.expect(pool.acquire() == null);
    try std.testing.expectEqual(@as(usize, 4), pool.allocatedCount());

    var first: ?*owners.Packet = null;
    var last: ?*owners.Packet = null;
    for (leased) |packet| {
        packet.next = first;
        first = packet;
        if (last == null) last = packet;
    }
    pool.releaseList(first.?, last.?);

    var reused: [4]*owners.Packet = undefined;
    for (&reused) |*slot| slot.* = pool.acquire().?;
    try std.testing.expect(pool.acquire() == null);
    try std.testing.expectEqual(@as(usize, 4), pool.allocatedCount());
    for (reused, 0..) |packet, i| {
        for (reused[i + 1 ..]) |other| try std.testing.expect(packet != other);
    }
}
