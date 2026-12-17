// Shared Watch and native columns preserve global slot identities through owner handoff and terminal consumption.
const std = @import("std");
const wizdns = @import("wizdns");
const api = wizdns.runtime.owner_loop;
const compat = wizdns.platform.compat;
const backend_fixture = @import("../../support/platform/event_backend.zig");
const PollBackend = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);

fn readWatch(loop: anytype, object: api.ObjectId, watch: api.WatchId, endpoint: *compat.wakeup.WakeupSocket) !void {
    endpoint.trigger();
    try compat.net.waitReadable(endpoint.recv_sock, 1000);
    const until = compat.time.monotonicNs() + std.time.ns_per_s;
    while (compat.time.monotonicNs() < until) {
        _ = try loop.wait(100);
        while (loop.nextReady()) |ready| {
            try std.testing.expectEqual(object, ready.id);
            while (try loop.nextWatchEvent(ready.id)) |event| {
                try std.testing.expect(event.result == .ready);
                if (event.result.ready.read) {
                    try std.testing.expectEqual(watch, event.id);
                    try endpoint.drain();
                    return;
                }
            }
        }
    }
    return error.MissingReadiness;
}

fn sharedWatches(comptime Backend: type) !void {
    const Loop = api.OwnerLoop(Backend, void);
    const Entry = struct { endpoint: compat.wakeup.WakeupSocket, owner: usize = 0, watch: ?api.WatchId };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Loop.Storage.init(failing.allocator(), 8, 257);
    defer storage.deinit();
    var loops: [8]Loop = undefined;
    var objects: [8]api.ObjectId = undefined;
    var initialized: usize = 0;
    defer for (loops[0..initialized], objects[0..initialized]) |*loop, object| {
        loop.releaseObject(object) catch unreachable;
        loop.deinit();
    };
    for (&loops, &objects) |*loop, *object| {
        loop.* = try Loop.initShared(failing.allocator(), &storage);
        object.* = loop.createObject() catch |err| {
            loop.deinit();
            return err;
        };
        initialized += 1;
        try std.testing.expectEqual(@intFromPtr(storage.watch_columns.items(.watch).ptr), @intFromPtr(loop.watches.ptr));
        try std.testing.expectEqual(@intFromPtr(storage.watch_columns.items(.registration).ptr), @intFromPtr(loop.backend.records.ptr));
    }
    var entries: [257]Entry = undefined;
    var created: usize = 0;
    defer {
        for (entries[0..created]) |entry| {
            compat.socket.close(entry.endpoint.send_sock);
            if (entry.watch) |watch| loops[entry.owner].closeSocket(watch) catch unreachable;
        }
        for (&loops) |*loop| while (loop.watch_count != 0) {
            _ = loop.wait(0) catch unreachable;
            while (loop.nextReady()) |ready| while (loop.nextWatchEvent(ready.id) catch unreachable) |event| {
                std.debug.assert(event.result == .closed);
            };
        };
    }
    for (&entries) |*entry| {
        const endpoint = try compat.wakeup.WakeupSocket.init();
        const watch = loops[0].adoptSocket(objects[0], endpoint.recv_sock) catch |err| {
            compat.socket.close(endpoint.recv_sock);
            compat.socket.close(endpoint.send_sock);
            return err;
        };
        entry.* = .{ .endpoint = endpoint, .watch = watch };
        created += 1;
        try loops[0].setInterest(watch, .{ .read = true });
        for (loops[1..]) |*other| {
            try std.testing.expectError(error.StaleWatch, other.borrowSocket(watch));
            try std.testing.expectError(error.StaleWatch, other.closeSocket(watch));
            const id: compat.events.RegistrationId = .{ .slot = watch.slot, .token = @as(u64, watch.generation) << 32 | watch.slot };
            try std.testing.expectError(error.UnknownRegistration, other.backend.register(endpoint.recv_sock, id, .{ .read = true }));
            try std.testing.expectError(error.UnknownRegistration, other.backend.modify(endpoint.recv_sock, id, .{ .write = true }));
            try std.testing.expectError(error.UnknownRegistration, other.backend.unregister(endpoint.recv_sock, id));
        }
    }
    try std.testing.expectEqual(257, storage.watches_used);
    const extra = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(extra);
    for (&loops, objects) |*loop, object| try std.testing.expectError(error.CapacityExceeded, loop.adoptSocket(object, extra));
    try backend_fixture.preparePollInput(&loops[0].backend);
    if (Backend == PollBackend) {
        try std.testing.expectEqual(257, storage.poll_storage.rows.len);
        try std.testing.expectEqual(258, storage.poll_storage.leased_rows);
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try readWatch(&loops[0], objects[0], entries[64].watch.?, &entries[64].endpoint);
    // Constructing or stopping another backend must not clear this owner's native columns.
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    for (0..2) |_| {
        var spare = try Loop.initShared(failing.allocator(), &storage);
        spare.deinit();
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try readWatch(&loops[0], objects[0], entries[64].watch.?, &entries[64].endpoint);
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    for ([_]usize{ 0, 128, 256 }) |i| try loops[0].detachSocket(entries[i].watch.?);
    _ = try loops[0].wait(0);
    var transferred: usize = 0;
    while (loops[0].nextReady()) |ready| while (try loops[0].nextWatchEvent(ready.id)) |event| {
        try std.testing.expect(event.result == .detached);
        const fd = event.result.detached;
        for (&entries) |*entry| {
            if (entry.endpoint.recv_sock != fd) continue;
            const previous = entry.watch.?;
            entry.watch = null;
            entry.watch = loops[1].adoptSocket(objects[1], fd) catch |err| {
                compat.socket.close(fd);
                return err;
            };
            entry.owner = 1;
            const replacement = entry.watch.?;
            try std.testing.expectEqual(previous.slot, replacement.slot);
            try std.testing.expect(previous.generation != replacement.generation);
            try std.testing.expectError(error.StaleWatch, loops[0].borrowSocket(replacement));
            try std.testing.expectError(error.StaleWatch, loops[1].borrowSocket(previous));
            try std.testing.expect(loops[0].objectForSocket(fd) == null);
            try loops[1].setInterest(replacement, .{ .read = true });
            transferred += 1;
            break;
        }
    };
    try std.testing.expectEqual(3, transferred);
    try std.testing.expectEqual(257, storage.watches_used);
    try backend_fixture.preparePollInput(&loops[0].backend);
    try backend_fixture.preparePollInput(&loops[1].backend);
    if (Backend == PollBackend) try std.testing.expectEqual(259, storage.poll_storage.leased_rows);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try readWatch(&loops[1], objects[1], entries[0].watch.?, &entries[0].endpoint);
    try readWatch(&loops[0], objects[0], entries[64].watch.?, &entries[64].endpoint);
    try std.testing.expect(!failing.has_induced_failure);
}

test "shared watches: one of eight owners registers the full pool and hands native slots to another owner" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| try sharedWatches(Backend);
}
