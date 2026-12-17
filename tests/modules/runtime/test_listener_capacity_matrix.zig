// Shared listener admission includes stream and QUIC owners without duplicating metrics.
const std = @import("std");
const wizdns = @import("wizdns");
const Capacity = wizdns.runtime.capacity.Capacity;
const Stream = wizdns.runtime.listener.stream_runtime.Runtime;
const Datagram = wizdns.internals.runtime.listener.datagram_runtime.Runtime;

test "listener capacity: mixed transports share Q and independent listeners retain their slots" {
    var shared: Capacity = .{ .limit = 3 };
    var separate: Capacity = .{ .limit = 1 };
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 3 };
    var stream = try Stream.init(std.testing.allocator, .{ .poller_count = 8 }, &connections);
    defer stream.deinit();
    var quic = Datagram.init(std.testing.allocator, &connections);
    var other_connections: Capacity = .{ .limit = 1 };
    var other = Datagram.init(std.testing.allocator, &other_connections);
    stream.configureAdmissionBudget(&shared, 6);
    quic.configureAdmissionBudget(&shared, 6);
    quic.runtime_metrics.report_query_capacity = false;
    other.configureAdmissionBudget(&separate, 2);
    try stream.tryAdmitInflightQuery();
    try quic.tryAdmitInflightQuery();
    try stream.tryAdmitInflightQuery();
    try std.testing.expectError(error.ListenerAdmissionActiveUnitsExceeded, quic.tryAdmitInflightQuery());
    try std.testing.expectError(error.ListenerAdmissionActiveUnitsExceeded, stream.tryAdmitInflightQuery());
    try other.tryAdmitInflightQuery();
    try std.testing.expectEqual(3, shared.active.load(.acquire));
    try std.testing.expectEqual(2, stream.runtime_metrics.inflight_jobs.load(.acquire));
    try std.testing.expectEqual(1, quic.runtime_metrics.inflight_jobs.load(.acquire));
    try std.testing.expectEqual(3, stream.runtime_metrics.snapshot(.{}).admission_hard_active_units);
    try std.testing.expectEqual(0, quic.runtime_metrics.snapshot(.{}).admission_hard_active_units);
    stream.finishInflightQuery();
    try quic.tryAdmitInflightQuery();
    stream.finishInflightQuery();
    quic.finishInflightQuery();
    quic.finishInflightQuery();
    other.finishInflightQuery();
    try std.testing.expectEqual(0, shared.active.load(.acquire));
    try std.testing.expectEqual(0, separate.active.load(.acquire));
}

test "listener capacity: competing owners never exceed a single shared slot" {
    const Worker = struct {
        capacity: *Capacity,
        start: *std.Io.Event,
        successes: usize = 0,
        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            for (0..1000) |_| {
                if (!self.capacity.tryAcquire()) continue;
                std.debug.assert(self.capacity.active.load(.acquire) == 1);
                self.successes += 1;
                self.capacity.release();
            }
        }
    };
    var capacity: Capacity = .{ .limit = 1 };
    var start: std.Io.Event = .unset;
    var workers: [8]Worker = undefined;
    var threads: [8]std.Thread = undefined;
    var initialized: usize = 0;
    defer {
        start.set(std.testing.io);
        for (threads[0..initialized]) |thread| thread.join();
    }
    for (&workers, &threads) |*worker, *thread| {
        worker.* = .{ .capacity = &capacity, .start = &start };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        initialized += 1;
    }
    start.set(std.testing.io);
    for (threads) |thread| thread.join();
    initialized = 0;
    var total: usize = 0;
    for (workers) |worker| total += worker.successes;
    try std.testing.expect(total != 0);
    try std.testing.expectEqual(0, capacity.active.load(.acquire));
}

test "listener capacity: stream handshake and QUIC connections share slots independently of queries" {
    var queries: Capacity = .{ .limit = 2 };
    var connections: Capacity = .{ .limit = 2 };
    var stream = try Stream.init(std.testing.allocator, .{ .poller_count = 8 }, &connections);
    defer stream.deinit();
    stream.configureAdmissionBudget(&queries, 4);
    var quic = Datagram.init(std.testing.allocator, &connections);
    quic.configureAdmissionBudget(&queries, 4);
    quic.runtime_metrics.report_query_capacity = false;
    try stream.tryAdmitAcceptedConnection();
    const routing = @import("wizdns").internals.ingress.quic.connection_routes;
    const routes = try routing.Routes(u8).create(std.testing.allocator, &connections, 8);
    defer routes.destroy();
    const key = @import("wizdns").internals.transport.quic.runtime.CidKey.fromCid(.{ .datalen = 1, .data = @splat(1) });
    const lease = (try routes.reserve(7, key)).lease;
    try std.testing.expectError(error.ListenerAdmissionActiveUnitsExceeded, stream.tryAdmitAcceptedConnection());
    const other_key = @import("wizdns").internals.transport.quic.runtime.CidKey.fromCid(.{ .datalen = 1, .data = @splat(2) });
    try std.testing.expectError(error.ConnectionLimit, routes.reserve(0, other_key));
    try std.testing.expectEqual(2, stream.snapshot(.{}).active_units);
    try std.testing.expectEqual(0, queries.active.load(.acquire));
    try quic.tryAdmitInflightQuery();
    try stream.tryAdmitInflightQuery();
    quic.finishInflightQuery();
    stream.finishInflightQuery();
    // Query termination keeps connection storage reserved through protocol retirement.
    try std.testing.expectEqual(2, connections.active.load(.acquire));
    connections.release();
    const other = (try routes.reserve(0, other_key)).lease;
    try routes.release(other);
    try routes.release(lease);
    try std.testing.expectEqual(0, connections.active.load(.acquire));
}

test "listener capacity: connection credit outlives payload and object frees" {
    const Observer = struct {
        capacity: *Capacity,
        frees: usize = 0,
        early_release: bool = false,
        fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, address: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.early_release = self.early_release or self.capacity.active.load(.acquire) != 1;
            self.frees += 1;
            std.testing.allocator.rawFree(memory, alignment, address);
        }
    };
    const Connection = struct {
        allocator: std.mem.Allocator,
        admission: ?*Capacity,
        payload: []u8,
        pub fn deinitResources(self: *@This()) void {
            self.allocator.free(self.payload);
        }
    };
    for ([_]bool{ true, false }) |owns_credit| {
        var capacity: Capacity = .{ .limit = 1 };
        try std.testing.expect(capacity.tryAcquire());
        var observer: Observer = .{ .capacity = &capacity };
        const conn = setup: {
            const value = try std.testing.allocator.create(Connection);
            errdefer std.testing.allocator.destroy(value);
            value.* = .{
                .allocator = .{ .ptr = &observer, .vtable = &.{ .alloc = std.mem.Allocator.noAlloc, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap, .free = Observer.free } },
                .admission = if (owns_credit) &capacity else null,
                .payload = try std.testing.allocator.alloc(u8, 32),
            };
            break :setup value;
        };
        wizdns.runtime.listener.stream_connection.destroy(conn);
        try std.testing.expectEqual(2, observer.frees);
        try std.testing.expect(!observer.early_release);
        try std.testing.expectEqual(@as(usize, if (owns_credit) 0 else 1), capacity.active.load(.acquire));
        if (!owns_credit) capacity.release();
    }
}
