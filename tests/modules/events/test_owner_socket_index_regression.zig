// Socket identity nodes live with watches through retirement and detach delivery.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const owner = wizdns.runtime.owner_loop;
const count = 257;
const PollBackend = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);

fn drainClosed(loop: anytype) !void {
    while (loop.nextReady()) |ready| while (try loop.nextWatchEvent(ready.id)) |event| {
        try std.testing.expect(event.result == .closed);
    };
}

fn socketIndex(comptime Backend: type) !void {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var loop = try owner.OwnerLoop(Backend, void).init(failing.allocator(), 1, count);
    defer loop.deinit();
    const object = try loop.createObject();
    defer loop.releaseObject(object) catch unreachable;
    var watches: [count]owner.WatchId = undefined;
    var sockets: [count]compat.socket.socket_t = undefined;
    var initialized: usize = 0;
    defer {
        for (watches[0..initialized]) |watch| loop.closeSocket(watch) catch unreachable;
        while (loop.watch_count != 0) {
            _ = loop.wait(0) catch unreachable;
            drainClosed(&loop) catch unreachable;
        }
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (&watches, &sockets) |*watch, *fd| {
        fd.* = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
        watch.* = loop.adoptSocket(object, fd.*) catch |err| {
            compat.socket.close(fd.*);
            return err;
        };
        initialized += 1;
        try std.testing.expectEqual(object, loop.objectForSocket(fd.*).?);
        try std.testing.expectError(error.DuplicateSocket, loop.adoptSocket(object, fd.*));
    }
    for (0..8) |_| {
        for ([_]usize{ 0, 128, 256 }) |i| try loop.detachSocket(watches[i]);
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady().?.reasons.closed);
        for ([_]usize{ 256, 128, 0 }) |i| {
            try std.testing.expectError(error.DuplicateSocket, loop.adoptSocket(object, sockets[i]));
            try std.testing.expectEqual(object, loop.objectForSocket(sockets[i]).?);
            const previous = watches[i];
            const event = (try loop.nextWatchEvent(object)).?;
            try std.testing.expectEqual(previous, event.id);
            try std.testing.expectEqual(sockets[i], event.result.detached);
            try std.testing.expect(loop.objectForSocket(sockets[i]) == null);
            watches[i] = loop.adoptSocket(object, sockets[i]) catch |err| {
                compat.socket.close(sockets[i]);
                return err;
            };
            try std.testing.expect(watches[i].generation != previous.generation);
            try std.testing.expectError(error.StaleWatch, loop.borrowSocket(previous));
            try std.testing.expectError(error.DuplicateSocket, loop.adoptSocket(object, sockets[i]));
        }
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        try std.testing.expectEqual(count, loop.watch_count);
    }
    for (watches) |watch| try loop.closeSocket(watch);
    _ = try loop.wait(0);
    // Physically closed fd identities are free before their terminal watch events are consumed.
    for (sockets) |fd| try std.testing.expect(loop.objectForSocket(fd) == null);
    try std.testing.expectEqual(count, loop.watch_count);
    try drainClosed(&loop);
    initialized = 0;
    try std.testing.expectEqual(0, loop.watch_count);
    try std.testing.expect(!failing.has_induced_failure);
}

test "native indices: 257 socket identities detach and readopt without allocating or losing fd exclusion" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| try socketIndex(Backend);
}

fn ownershipHandoff(comptime Backend: type) !void {
    var loop = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 2, 1);
    defer loop.deinit();
    var objects = [_]owner.ObjectId{ try loop.createObject(), try loop.createObject() };
    defer for (objects) |object| loop.releaseObject(object) catch unreachable;
    const sockets = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(sockets.send_sock);
    var watch: ?owner.WatchId = null;
    var fd_open = true;
    defer {
        if (loop.watch_count != 0) {
            loop.closeSocket(watch.?) catch unreachable;
            while (loop.watch_count != 0) {
                _ = loop.wait(0) catch unreachable;
                drainClosed(&loop) catch unreachable;
            }
        } else if (fd_open) compat.socket.close(sockets.recv_sock);
    }
    watch = try loop.adoptSocket(objects[0], sockets.recv_sock);
    for ([_]usize{ 1, 0 }, 0..) |target, step| {
        const source = objects[1 - target];
        try std.testing.expectEqual(source, loop.objectForSocket(sockets.recv_sock).?);
        try loop.detachSocket(watch.?);
        _ = try loop.wait(0);
        try std.testing.expectEqual(source, loop.objectForSocket(sockets.recv_sock).?);
        try std.testing.expectEqual(source, loop.nextReady().?.id);
        const event = (try loop.nextWatchEvent(source)).?;
        if (event.result == .detached or event.result == .closed) watch = null;
        if (event.result == .closed) fd_open = false;
        try std.testing.expect(event.result == .detached);
        try std.testing.expectEqual(sockets.recv_sock, event.result.detached);
        try std.testing.expect(loop.objectForSocket(sockets.recv_sock) == null);
        if (step == 0) {
            try loop.releaseObject(objects[0]);
            objects[0] = try loop.createObject();
            try std.testing.expectEqual(source.slot, objects[0].slot);
            try std.testing.expect(objects[0].generation != source.generation);
            try std.testing.expectError(error.StaleObject, loop.schedule(source, .{ .work = true }));
        }
        watch = try loop.adoptSocket(objects[target], sockets.recv_sock);
        try std.testing.expectEqual(objects[target], loop.objectForSocket(sockets.recv_sock).?);
    }
    try loop.closeSocket(watch.?);
    _ = try loop.wait(0);
    fd_open = false;
    try std.testing.expect(loop.objectForSocket(sockets.recv_sock) == null);
    try std.testing.expectEqual(1, loop.watch_count);
    try drainClosed(&loop);
    watch = null;
}

test "native indices: fd ownership follows consumed handoff and full object generation" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| try ownershipHandoff(Backend);
}
