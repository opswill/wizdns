// Stream notifications borrow stable records and withdraw both queue memberships before native or protocol slot reuse.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Owner = wizdns.internals.runtime.listener.stream_owner.Owner;
const Metrics = wizdns.runtime.wait_metrics.WaitMetrics;
const Pair = compat.wakeup.WakeupSocket;

const Registration = struct { pair: Pair, slot: usize };

fn adopt(owner: *Owner) !Registration {
    const pair = try Pair.init();
    const slot = owner.adopt(pair.recv_sock, owner) catch |err| {
        compat.socket.close(pair.recv_sock);
        compat.socket.close(pair.send_sock);
        return err;
    };
    return .{ .pair = pair, .slot = slot };
}

test "stream notices: local work deduplicates and is withdrawn before interest or registration reuse" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 2, &metrics);
    defer owner.deinit();
    const entry = try adopt(&owner);
    defer compat.socket.close(entry.pair.send_sock);
    try owner.modify(entry.pair.recv_sock, entry.slot, compat.poll.POLL.IN);
    for (0..3) |_| try owner.requestWork(entry.slot);
    try std.testing.expectEqual(1, (try owner.wait(-1)).ready_count);
    const ready = owner.nextReady().?;
    try std.testing.expectEqual(entry.slot, ready.slot);
    try std.testing.expectEqual(compat.poll.POLL.IN, ready.flags);
    try std.testing.expect(owner.nextReady() == null);
    try owner.requestWork(entry.slot);
    try owner.modify(entry.pair.recv_sock, entry.slot, 0);
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextReady() == null);
    try owner.modify(entry.pair.recv_sock, entry.slot, compat.poll.POLL.IN);
    try owner.requestWork(entry.slot);
    owner.unregister(entry.slot);
    try std.testing.expectError(error.UnknownRegistration, owner.requestWork(entry.slot));
    const replacement = try adopt(&owner);
    defer compat.socket.close(replacement.pair.send_sock);
    defer owner.unregister(replacement.slot);
    try owner.modify(replacement.pair.recv_sock, replacement.slot, 0);
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextReady() == null);
    try owner.modify(replacement.pair.recv_sock, replacement.slot, compat.poll.POLL.IN);
    try owner.requestWork(replacement.slot);
    try std.testing.expectEqual(1, (try owner.wait(-1)).ready_count);
    try std.testing.expectEqual(replacement.slot, owner.nextReady().?.slot);
    try std.testing.expect(owner.nextReady() == null);
}

test "stream notices: repeated mixed withdrawal and slot reuse never leave queue references or allocate" {
    const count = 16;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var metrics: Metrics = .{};
    var owner = try Owner.init(failing.allocator(), count, &metrics);
    defer owner.deinit();
    var pairs: [count]Registration = undefined;
    var initialized: usize = 0;
    defer for (pairs[0..initialized]) |entry| {
        owner.unregister(entry.slot);
        compat.socket.close(entry.pair.send_sock);
    };
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (&pairs) |*entry| {
        entry.* = try adopt(&owner);
        initialized += 1;
    }
    for (0..8) |_| {
        for (&pairs) |*entry| {
            const pair = &entry.pair;
            const slot = entry.slot;
            try owner.modify(pair.recv_sock, slot, compat.poll.POLL.IN);
            try owner.setDeadline(slot, 0);
            pair.trigger();
        }
        _ = try owner.wait(100);
        try std.testing.expectEqual(count, owner.ready.len);
        try std.testing.expectEqual(count, owner.expired.len);
        for (&pairs, 0..) |*entry, i| {
            const pair = &entry.pair;
            const slot = entry.slot;
            if (i % 2 == 0) {
                owner.unregister(slot);
                const replacement = try adopt(&owner);
                compat.socket.close(pair.send_sock);
                entry.* = replacement;
                try owner.modify(entry.pair.recv_sock, entry.slot, 0);
            } else {
                try owner.modify(pair.recv_sock, slot, 0);
                try owner.setDeadline(slot, std.math.maxInt(u64) - 1);
            }
        }
        try std.testing.expect(owner.nextReady() == null);
        try std.testing.expect(owner.nextExpired() == null);
        try std.testing.expectEqual(0, owner.ready.len);
        try std.testing.expectEqual(0, owner.expired.len);
        while (owner.loop.watch_count > count) {
            _ = try owner.wait(100);
            try std.testing.expect(owner.nextReady() == null);
            try std.testing.expect(owner.nextExpired() == null);
        }
        try std.testing.expectEqual(count, owner.loop.object_count);
    }
    try std.testing.expect(!failing.has_induced_failure);
}

test "stream notices: abandoned detached socket withdraws both notices before immediate native record reuse" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var metrics: Metrics = .{};
    var owner = try Owner.init(failing.allocator(), 1, &metrics);
    defer owner.deinit();
    var entry = try adopt(&owner);
    const pair = entry.pair;
    defer compat.socket.close(pair.send_sock);
    defer owner.unregister(entry.slot);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try owner.modify(pair.recv_sock, entry.slot, compat.poll.POLL.IN);
    try owner.detach(entry.slot);
    while (owner.loop.watch_count != 0) {
        try owner.setDeadline(entry.slot, 0);
        _ = try owner.wait(100);
        if (owner.loop.watch_count != 0) {
            while (owner.nextReady() != null) {}
            while (owner.nextExpired() != null) {}
        }
    }
    try std.testing.expectEqual(1, owner.ready.len);
    try std.testing.expectEqual(1, owner.expired.len);
    const old_index = entry.slot;
    const old_id = owner.loop.payloads[old_index].object.?;
    owner.unregister(entry.slot);
    try std.testing.expectEqual(0, owner.ready.len);
    try std.testing.expectEqual(0, owner.expired.len);
    var address = try compat.dns_resolve.parseIpLiteral("127.0.0.1", 0);
    try std.testing.expectError(error.GetSockNameFailed, compat.socket.getsockname(pair.recv_sock, address.sockaddrMut(), &address.len));
    entry = try adopt(&owner);
    defer compat.socket.close(entry.pair.send_sock);
    try std.testing.expectEqual(old_index, entry.slot);
    try std.testing.expect(owner.loop.payloads[old_index].object.?.generation != old_id.generation);
    try std.testing.expect(owner.nextReady() == null);
    try std.testing.expect(owner.nextExpired() == null);
    try std.testing.expect(!failing.has_induced_failure);
}

test "stream records: pointer lookup and native retirement share one preallocated registration" {
    const count = 257;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var metrics: Metrics = .{};
    var owner = try Owner.init(failing.allocator(), count, &metrics);
    defer owner.deinit();
    var entries: [count]Registration = undefined;
    var objects: [count]u8 = @splat(0);
    var initialized: usize = 0;
    defer for (entries[0..initialized]) |entry| {
        owner.unregister(entry.slot);
        compat.socket.close(entry.pair.send_sock);
    };
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (&entries, &objects) |*entry, *object| {
        var pair = try Pair.init();
        const slot = owner.adopt(pair.recv_sock, object) catch |err| {
            pair.deinit();
            return err;
        };
        entry.* = .{ .pair = pair, .slot = slot };
        initialized += 1;
        try owner.modify(pair.recv_sock, slot, 0);
        try owner.setDeadline(slot, 0);
        try std.testing.expect(owner.connection(u8, slot) == object);
    }
    _ = try owner.wait(0);
    try std.testing.expectEqual(count, owner.expired.len);
    for ([_]usize{ 0, 128, 256 }) |i| {
        const old_slot = entries[i].slot;
        owner.unregister(old_slot);
        try std.testing.expect(owner.connection(u8, old_slot) == null);
        var replacement = try Pair.init();
        const new_slot = owner.adopt(replacement.recv_sock, &objects[i]) catch |err| {
            replacement.deinit();
            return err;
        };
        compat.socket.close(entries[i].pair.send_sock);
        entries[i] = .{ .pair = replacement, .slot = new_slot };
        try std.testing.expect(new_slot != old_slot);
        try std.testing.expect(owner.connection(u8, new_slot) == &objects[i]);
        try owner.modify(replacement.recv_sock, new_slot, 0);
    }
    try std.testing.expectEqual(count - 3, owner.expired.len);
    while (owner.nextExpired()) |slot| try std.testing.expect(owner.connection(u8, slot) != null);
    while (owner.loop.watch_count > count) {
        _ = try owner.wait(100);
        try std.testing.expect(owner.nextReady() == null);
        try std.testing.expect(owner.nextExpired() == null);
    }
    try std.testing.expectEqual(count, owner.loop.object_count);
    for (&entries, &objects) |entry, *object| try std.testing.expect(owner.connection(u8, entry.slot) == object);
    try std.testing.expect(!failing.has_induced_failure);
}

test "stream records: full retiring storage rejects adoption without taking the caller socket" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var metrics: Metrics = .{};
    var owner = try Owner.init(failing.allocator(), 1, &metrics);
    defer owner.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (0..owner.loop.objects.len) |_| {
        const entry = try adopt(&owner);
        defer compat.socket.close(entry.pair.send_sock);
        owner.unregister(entry.slot);
        try std.testing.expect(owner.connection(Owner, entry.slot) == null);
    }
    var pair = try Pair.init();
    var adopted = false;
    defer {
        if (!adopted) compat.socket.close(pair.recv_sock);
        compat.socket.close(pair.send_sock);
    }
    try std.testing.expectError(error.CapacityExceeded, owner.adopt(pair.recv_sock, &metrics));
    var address = try compat.dns_resolve.parseIpLiteral("127.0.0.1", 0);
    try compat.socket.getsockname(pair.recv_sock, address.sockaddrMut(), &address.len);
    while (owner.loop.watch_count != 0) {
        _ = try owner.wait(100);
        try std.testing.expect(owner.nextReady() == null);
        try std.testing.expect(owner.nextExpired() == null);
    }
    try std.testing.expectEqual(0, owner.loop.object_count);
    const slot = try owner.adopt(pair.recv_sock, &metrics);
    adopted = true;
    defer owner.unregister(slot);
    try std.testing.expect(owner.connection(Metrics, slot) == &metrics);
    try owner.modify(pair.recv_sock, slot, compat.poll.POLL.IN);
    pair.trigger();
    _ = try owner.wait(100);
    try std.testing.expectEqual(slot, owner.nextReady().?.slot);
    try std.testing.expect(owner.nextReady() == null);
    try std.testing.expect(!failing.has_induced_failure);
}

test "stream shared objects: handoff retains the source and isolates target slots until protocol release" {
    var storage = try Owner.Storage.init(std.testing.allocator, 4, 4);
    defer storage.deinit();
    var metrics: Metrics = .{};
    var source = try Owner.initShared(std.testing.allocator, &storage, &metrics);
    defer source.deinit();
    var target = try Owner.initShared(std.testing.allocator, &storage, &metrics);
    defer target.deinit();
    const pair = try Pair.init();
    defer compat.socket.close(pair.send_sock);
    var owned = false;
    defer if (!owned) compat.socket.close(pair.recv_sock);
    const source_slot = try source.adopt(pair.recv_sock, &metrics);
    owned = true;
    defer source.unregister(source_slot);
    try source.modify(pair.recv_sock, source_slot, compat.poll.POLL.IN);
    try source.detach(source_slot);
    const deadline = compat.time.monotonicNs() + 2 * std.time.ns_per_s;
    while (source.loop.watch_count != 0) {
        if (compat.time.monotonicNs() >= deadline) return error.DetachTimeout;
        _ = try source.wait(100);
        while (source.nextReady()) |_| {}
    }
    const fd = source.takeDetached(source_slot).?;
    const target_slot = target.adopt(fd, &metrics) catch |err| {
        compat.socket.close(fd);
        return err;
    };
    defer target.unregister(target_slot);
    try std.testing.expectEqual(2, storage.used);
    try std.testing.expect(source_slot != target_slot);
    try std.testing.expect(source.connection(Metrics, source_slot) == &metrics);
    try std.testing.expect(source.connection(Metrics, target_slot) == null);
    try std.testing.expect(target.connection(Metrics, source_slot) == null);
    try target.modify(fd, target_slot, compat.poll.POLL.IN);
    source.unregister(source_slot);
    try std.testing.expectEqual(1, storage.used);
    try std.testing.expect(target.connection(Metrics, target_slot) == &metrics);
    var address = try compat.dns_resolve.parseIpLiteral("127.0.0.1", 0);
    try compat.socket.getsockname(fd, address.sockaddrMut(), &address.len);
    target.unregister(target_slot);
    while (target.loop.watch_count != 0) {
        _ = try target.wait(100);
        while (target.nextReady()) |_| {}
    }
    try std.testing.expectEqual(0, storage.used);
}

test "stream shared storage: one of eight production owners accepts the full listener connection budget" {
    const Runtime = wizdns.runtime.listener.stream_runtime.Runtime;
    const count = 257;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = count };
    var runtime = try Runtime.init(failing.allocator(), .{ .poller_count = 8 }, &connections);
    defer runtime.deinit();
    var owners: [8]Owner = undefined;
    var initialized: usize = 0;
    defer for (owners[0..initialized]) |*owner| owner.deinit();
    for (&owners) |*owner| {
        owner.* = try Owner.initShared(failing.allocator(), &runtime.owner_storage, &runtime.runtime_metrics.wait);
        initialized += 1;
    }
    var entries: [count]Registration = undefined;
    var created: usize = 0;
    defer for (entries[0..created]) |entry| {
        owners[0].unregister(entry.slot);
        connections.release();
        compat.socket.close(entry.pair.send_sock);
    };
    for (&entries) |*entry| {
        try runtime.tryAdmitAcceptedConnection();
        entry.* = adopt(&owners[0]) catch |err| {
            connections.release();
            return err;
        };
        created += 1;
        try owners[0].modify(entry.pair.recv_sock, entry.slot, compat.poll.POLL.IN);
        for (owners[1..]) |*other| try std.testing.expect(other.connection(Owner, entry.slot) == null);
    }
    try std.testing.expectEqual(count, runtime.owner_storage.used);
    try std.testing.expectEqual(count, runtime.owner_storage.watches_used);
    try std.testing.expectEqual(count, connections.active.load(.acquire));
    try std.testing.expectError(error.ListenerAdmissionActiveUnitsExceeded, runtime.tryAdmitAcceptedConnection());
    try std.testing.expect(runtime.owner_storage.watches_used < runtime.owner_storage.watch_columns.len);
    try @import("../../support/platform/event_backend.zig").preparePollInput(&owners[0].loop.backend);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    _ = try owners[0].wait(0);
    var ready: usize = 0;
    while (owners[0].nextReady()) |_| ready += 1;
    try std.testing.expectEqual(count, ready);
    try std.testing.expect(!failing.has_induced_failure);
}
