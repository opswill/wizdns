// Resolver lane scheduling merges causes and revokes stale batches without losing fresh work.
const std = @import("std");
const Owner = @import("wizdns").internals.upstream.resolver.socket_owner.Owner;

test "resolver schedule merges timer and work and bounds self rescheduling to the next wait" {
    var owner = try Owner.init(std.testing.allocator, 2, 2, null);
    defer owner.deinit(std.testing.allocator);
    for (0..8) |_| {
        try owner.refreshLane(0, 0, true);
        try owner.refreshLane(1, 0, true);
    }
    _ = try owner.wait(0);
    var seen = [_]bool{ false, false };
    var count: usize = 0;
    while (owner.nextLane()) |ready| {
        try std.testing.expect(!seen[ready.index]);
        seen[ready.index] = true;
        count += 1;
        try std.testing.expect(ready.timer and ready.work);
        try owner.refreshLane(ready.index, 0, true);
    }
    try std.testing.expectEqual(@as(usize, 2), count);
    _ = try owner.wait(0);
    count = 0;
    while (owner.nextLane()) |ready| {
        try std.testing.expect(ready.timer and ready.work);
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), count);
}

test "resolver schedule cancellation revokes timer and work independently" {
    const Mode = enum { cancel_timer, cancel_work, cancel_both, restore_timer, restore_work };
    for (std.meta.tags(Mode)) |mode| {
        var owner = try Owner.init(std.testing.allocator, 1, 1, null);
        defer owner.deinit(std.testing.allocator);
        try owner.refreshLane(0, 0, true);
        _ = try owner.wait(0);
        switch (mode) {
            .cancel_timer => try owner.refreshLane(0, null, true),
            .cancel_work => try owner.refreshLane(0, 0, false),
            .cancel_both => try owner.refreshLane(0, null, false),
            .restore_timer => {
                try owner.refreshLane(0, null, true);
                try owner.refreshLane(0, 0, true);
            },
            .restore_work => {
                try owner.refreshLane(0, 0, false);
                try owner.refreshLane(0, 0, true);
            },
        }
        if (mode == .cancel_both) {
            try std.testing.expect(owner.nextLane() == null);
        } else {
            const ready = owner.nextLane() orelse return error.MissingUncanceledCause;
            try std.testing.expectEqual(mode == .cancel_work or mode == .restore_work, ready.timer);
            try std.testing.expectEqual(mode == .cancel_timer or mode == .restore_timer, ready.work);
            try std.testing.expect(owner.nextLane() == null);
        }
        // A newly restored reason must survive revoking the older notification.
        if (mode == .restore_timer or mode == .restore_work) {
            _ = try owner.wait(0);
            const fresh = owner.nextLane() orelse return error.MissingRestoredCause;
            try std.testing.expectEqual(mode == .restore_timer, fresh.timer);
            try std.testing.expectEqual(mode == .restore_work, fresh.work);
            try std.testing.expect(owner.nextLane() == null);
        }
    }
}

test "resolver schedule teardown removes queued causes before releasing identities" {
    var owner = try Owner.init(std.testing.allocator, 1, 1, null);
    defer owner.deinit(std.testing.allocator);
    try owner.refreshLane(0, 0, true);
    _ = try owner.wait(0);
    owner.clearLanes();
    try std.testing.expectEqual(0, owner.ready_lanes.len);
    try std.testing.expectEqual(0, owner.ready_sockets.len);
    try std.testing.expectEqual(0, owner.loop.object_count);
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextLane() == null);
}
