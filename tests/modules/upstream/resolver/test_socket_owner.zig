// Resolver persistent registrations retain retired sockets and detach external wake sources.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Owner = wizdns.internals.upstream.resolver.socket_owner.Owner;
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;

fn expectOpen(fd: compat.socket.socket_t) !void {
    var addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try compat.socket.getsockname(fd, addr.sockaddrMut(), &addr.len);
}

test "resolver owner retires old socket before dispatch slot reuse and preserves external wake" {
    var wake = try compat.wakeup.WakeupSocket.init();
    defer wake.deinit();
    var owner = try Owner.init(std.testing.allocator, 2, 6, null);
    var released = false;
    defer if (!released) owner.deinit(std.testing.allocator);
    try owner.refreshSockets(1, .{ .fd = wake.recv_sock, .interest = .{ .read = true } }, true);
    const old = try TcpPair.init();
    defer compat.socket.close(old.peer);
    owner.refreshSockets(0, .{ .fd = old.local, .interest = .{ .read = true } }, false) catch |err| {
        if (owner.loop.objectForSocket(old.local) == null) compat.socket.close(old.local);
        return err;
    };
    _ = try owner.wait(0);
    while (owner.nextSocket()) |_| {}
    try std.testing.expectEqual(@as(usize, 1), try compat.net.send(old.peer, "o", 0));
    _ = try owner.wait(1000);
    const sink = owner.sink();
    try std.testing.expect(sink.retire_fn(sink.context, old.local));
    try std.testing.expect(owner.nextSocket() == null);
    try expectOpen(old.local);
    const replacement = try TcpPair.init();
    defer compat.socket.close(replacement.peer);
    owner.refreshSockets(0, .{ .fd = replacement.local, .interest = .{ .read = true } }, false) catch |err| {
        if (owner.loop.objectForSocket(replacement.local) == null) compat.socket.close(replacement.local);
        return err;
    };
    _ = try owner.wait(0);
    while (owner.nextSocket()) |_| {}
    var byte: [1]u8 = undefined;
    // A registration-resume work event may ask the new socket to probe, but no old data moves.
    try std.testing.expectError(error.WouldBlock, compat.net.recv(replacement.local, &byte, 0));
    try std.testing.expectEqual(@as(usize, 1), try compat.net.send(replacement.peer, "n", 0));
    _ = try owner.wait(1000);
    try std.testing.expect(owner.nextSocket().?.ready.readable);
    try std.testing.expect(owner.nextSocket() == null);
    try std.testing.expectEqual(@as(usize, 1), try compat.net.recv(replacement.local, &byte, 0));
    try std.testing.expectEqual(@as(u8, 'n'), byte[0]);
    owner.deinit(std.testing.allocator);
    released = true;
    try expectOpen(wake.recv_sock);
    wake.trigger();
    try compat.net.waitReadable(wake.recv_sock, 1000);
    try wake.drain();
}

test "resolver owner keeps persistent lane routing across paused interest" {
    var owner = try Owner.init(std.testing.allocator, 2, 4, null);
    defer owner.deinit(std.testing.allocator);
    const a = try TcpPair.init();
    defer compat.socket.close(a.peer);
    owner.refreshSockets(0, .{ .fd = a.local, .interest = .{ .read = true } }, false) catch |err| {
        if (owner.loop.objectForSocket(a.local) == null) compat.socket.close(a.local);
        return err;
    };
    const b = try TcpPair.init();
    defer compat.socket.close(b.peer);
    owner.refreshSockets(1, .{ .fd = b.local, .interest = .{ .read = true } }, false) catch |err| {
        if (owner.loop.objectForSocket(b.local) == null) compat.socket.close(b.local);
        return err;
    };
    _ = try owner.wait(0);
    while (owner.nextSocket()) |_| {}
    try owner.refreshSockets(0, .{ .fd = a.local, .interest = .{} }, false);
    try std.testing.expectEqual(@as(usize, 1), try compat.net.send(a.peer, "a", 0));
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextSocket() == null);
    try owner.refreshSockets(0, .{ .fd = a.local, .interest = .{ .read = true } }, false);
    _ = try owner.wait(1000);
    const ready = owner.nextSocket().?;
    try std.testing.expectEqual(@as(usize, 0), ready.index);
    try std.testing.expect(ready.ready.readable);
    try std.testing.expect(owner.nextSocket() == null);
    try std.testing.expect(owner.loop.objectForSocket(a.local) != null);
    try std.testing.expect(owner.loop.objectForSocket(b.local) != null);
}

test "resolver owner returns live sockets to external drivers after native detach" {
    const pair = try TcpPair.init();
    defer pair.deinit();
    var owner = try Owner.init(std.testing.allocator, 1, 2, null);
    var released = false;
    defer if (!released) owner.finish(std.testing.allocator, true);
    try owner.refreshSockets(0, .{ .fd = pair.local, .interest = .{ .read = true } }, false);
    _ = try owner.wait(0);
    while (owner.nextSocket()) |_| {}
    owner.finish(std.testing.allocator, true);
    released = true;
    try expectOpen(pair.local);
    try std.testing.expectEqual(@as(usize, 1), try compat.net.send(pair.local, "x", 0));
    try compat.net.waitReadable(pair.peer, 1000);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try compat.net.recv(pair.peer, &byte, 0));
}

test "resolver owner revokes changed socket causes independently and merges unchanged roles" {
    const Mode = enum { unchanged, pause_primary, remove_auxiliary, remove_all };
    for (std.meta.tags(Mode)) |mode| {
        var primary = try compat.wakeup.WakeupSocket.init();
        defer primary.deinit();
        var auxiliary = try compat.wakeup.WakeupSocket.init();
        defer auxiliary.deinit();
        var owner = try Owner.init(std.testing.allocator, 1, 4, null);
        defer owner.deinit(std.testing.allocator);
        var sockets: wizdns.internals.outbound.dns_client.async_driver.DriverFd = .{
            .fd = primary.recv_sock,
            .interest = .{ .read = true },
            .read_watch_fd = auxiliary.recv_sock,
        };
        try owner.refreshSockets(0, sockets, true);
        _ = try owner.wait(0);
        while (owner.nextSocket()) |_| {}
        primary.trigger();
        auxiliary.trigger();
        _ = try owner.wait(1000);
        if (mode == .pause_primary) sockets.interest = .{};
        if (mode == .remove_auxiliary) sockets.read_watch_fd = null;
        try owner.refreshSockets(0, if (mode == .remove_all) null else sockets, true);
        if (mode == .remove_all) {
            try std.testing.expectEqual(0, owner.ready_sockets.len);
            try std.testing.expect(owner.nextSocket() == null);
        } else {
            const ready = owner.nextSocket() orelse return error.MissingUnchangedSocketCause;
            try std.testing.expectEqual(@as(usize, 0), ready.index);
            try std.testing.expectEqual(mode != .pause_primary, ready.ready.readable);
            try std.testing.expectEqual(mode != .remove_auxiliary, ready.ready.auxiliary);
            try std.testing.expect(!ready.ready.writable and !ready.ready.terminal);
            try std.testing.expect(owner.nextSocket() == null);
        }
    }
}

test "resolver owner delivers terminal socket events even with data interests paused" {
    var owner = try Owner.init(std.testing.allocator, 1, 2, null);
    defer owner.deinit(std.testing.allocator);
    const pair = try TcpPair.init();
    try owner.refreshSockets(0, .{ .fd = pair.local, .interest = .{} }, false);
    _ = try owner.wait(0);
    while (owner.nextSocket()) |_| {}
    compat.socket.close(pair.peer);
    _ = try owner.wait(1000);
    const ready = owner.nextSocket() orelse return error.MissingTerminalEvent;
    try std.testing.expect(ready.ready.terminal);
    try std.testing.expect(!ready.ready.readable and !ready.ready.writable);
    try std.testing.expect(owner.nextSocket() == null);
}
