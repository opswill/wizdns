// Sparse QUIC IDs share bounded history slots without changing stream lifetime or legal ordering.
const std = @import("std");
const wizdns = @import("wizdns");
const ids = wizdns.internals.runtime.listener.quic_stream_ids;
const slots = wizdns.internals.runtime.listener.quic_streams;

fn prepare(allocator: std.mem.Allocator) !void {
    var storage = try ids.Storage.init(allocator, 2);
    defer storage.deinit();
    var index = ids.Index.init(&storage);
    defer index.deinit();
    try index.open(2);
}

test "QUIC ID history: preparation rolls back and rejects empty storage" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, prepare, .{});
    try std.testing.expectError(error.InvalidCapacity, ids.Storage.init(std.testing.allocator, 0));
}

test "QUIC ID history: full storage still merges both neighbors and collapses the prefix" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try ids.Storage.init(failing.allocator(), 2);
    defer storage.deinit();
    var index = ids.Index.init(&storage);
    defer index.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try index.open(2);
    try index.open(4);
    try std.testing.expectEqual(2, storage.snapshot().used);
    try std.testing.expectError(error.CapacityExceeded, index.open(6));
    try index.open(3);
    try std.testing.expectEqual(1, storage.snapshot().used);
    try index.open(1);
    try index.open(0);
    try std.testing.expectEqual(5, index.next);
    try std.testing.expectEqual(0, storage.snapshot().used);
    for (0..4096) |i| try index.open(i);
    try std.testing.expectEqual(4096, index.next);
    try std.testing.expectEqual(0, storage.snapshot().used);
    try index.open((@as(u64, 1) << 60) - 1);
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "QUIC ID history: random ordering and duplicate IDs match an independent prefix oracle" {
    var storage = try ids.Storage.init(std.testing.allocator, 1024);
    defer storage.deinit();
    var index = ids.Index.init(&storage);
    defer index.deinit();
    var opened: [1024]bool = @splat(false);
    var prefix: usize = 0;
    var random = std.Random.DefaultPrng.init(0x83cae55);
    for (0..10000) |_| {
        const id = random.random().uintLessThan(usize, opened.len);
        try index.open(id);
        opened[id] = true;
        while (prefix < opened.len and opened[prefix]) prefix += 1;
        try std.testing.expectEqual(prefix, index.next);
        var node = index.tree.getMin();
        var previous_end: u64 = prefix;
        var covered: u64 = prefix;
        var count: usize = 0;
        while (node) |current| : (node = current.next()) {
            const range = @as(*@TypeOf(storage.ranges[0]), @fieldParentPtr("node", current));
            try std.testing.expect(current.key > previous_end);
            for (@intCast(current.key)..@intCast(range.end)) |i| try std.testing.expect(opened[i]);
            covered += range.end - current.key;
            count += 1;
            previous_end = range.end;
        }
        var expected: usize = 0;
        for (opened) |value| expected += @intFromBool(value);
        try std.testing.expectEqual(expected, covered);
        try std.testing.expectEqual(count, storage.snapshot().used);
    }
    for (0..opened.len) |i| try index.open(i);
    try std.testing.expectEqual(opened.len, index.next);
    try std.testing.expectEqual(0, storage.snapshot().used);
}

test "QUIC ID history: native open callback rejects sparse history while query records are free" {
    const State = wizdns.internals.ingress.doq.stream.StreamState;
    const Connection = struct { streams: slots.Index(State) };
    const open = wizdns.internals.transport.quic.runtime.streamOpenCallback(Connection);
    var storage = try slots.Storage(State).init(std.testing.allocator, 2);
    defer storage.deinit();
    var connections = [_]Connection{ .{ .streams = .init(&storage) }, .{ .streams = .init(&storage) } };
    defer for (&connections) |*conn| conn.streams.deinit();
    for (&connections) |*conn| {
        try std.testing.expectEqual(0, open(null, 8, conn));
        const state = conn.streams.remove(8).?;
        storage.release(state);
    }
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expectEqual(2, storage.ids.snapshot().used);
    try std.testing.expectEqual(wizdns.platform.bindings.quic.c.NGTCP2_ERR_CALLBACK_FAILURE, open(null, 16, &connections[0]));
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expectEqual(1, storage.ids.snapshot().rejected);
    // Filling real lower IDs releases history while keeping the active stream records valid.
    try std.testing.expectEqual(0, open(null, 0, &connections[0]));
    try std.testing.expectEqual(0, open(null, 4, &connections[0]));
    try std.testing.expectEqual(1, storage.ids.snapshot().used);
    try std.testing.expect(connections[0].streams.get(0) != null);
    try std.testing.expect(connections[0].streams.get(4) != null);
}

test "QUIC ID history: concurrent owners share and return one fixed range pool" {
    const Worker = struct {
        storage: *ids.Storage,
        ready: *std.Io.Event,
        release: *std.Io.Event,
        arrived: *std.atomic.Value(usize),
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            var index = ids.Index.init(self.storage);
            defer index.deinit();
            for (0..64) |i| index.open(i * 2 + 1) catch |err| {
                self.failure = err;
                break;
            };
            if (self.arrived.fetchAdd(1, .acq_rel) == 3) self.ready.set(std.testing.io);
            self.release.waitUncancelable(std.testing.io);
            if (self.failure == null) for (0..64) |i| index.open(i * 2) catch |err| {
                self.failure = err;
                break;
            };
        }
    };
    var storage = try ids.Storage.init(std.testing.allocator, 257);
    defer storage.deinit();
    var ready: std.Io.Event = .unset;
    var release: std.Io.Event = .unset;
    var arrived: std.atomic.Value(usize) = .init(0);
    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer {
        release.set(std.testing.io);
        for (threads[0..started]) |thread| thread.join();
    }
    for (&workers, &threads) |*worker, *thread| {
        worker.* = .{ .storage = &storage, .ready = &ready, .release = &release, .arrived = &arrived };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        started += 1;
    }
    try ready.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    try std.testing.expectEqual(256, storage.snapshot().used);
    release.set(std.testing.io);
    for (threads) |thread| thread.join();
    started = 0;
    for (workers) |worker| if (worker.failure) |failure| return failure;
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expectEqual(0, storage.snapshot().rejected);
}
