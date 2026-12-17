// Stream owner readiness, paused interests, slot reuse and retirement contracts.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Owner = wizdns.internals.runtime.listener.stream_owner.Owner;
const Metrics = wizdns.runtime.wait_metrics.WaitMetrics;

test "stream owner resumes unread data and separates wake from socket readiness" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 1, &metrics);
    defer owner.deinit();
    var pair = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(pair.send_sock);
    const slot = owner.adopt(pair.recv_sock, &metrics) catch |err| {
        compat.socket.close(pair.recv_sock);
        return err;
    };
    defer owner.unregister(slot);
    try owner.modify(pair.recv_sock, slot, 0);
    pair.trigger();
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextReady() == null);
    try owner.modify(pair.recv_sock, slot, compat.poll.POLL.IN);
    _ = try owner.wait(100);
    try std.testing.expectEqual(slot, owner.nextReady().?.slot);
    try std.testing.expect(owner.nextReady() == null);
    try pair.drain();
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextReady() == null);
    owner.trigger();
    try std.testing.expect((try owner.wait(100)).control);
    try std.testing.expect(owner.nextReady() == null);
}

test "stream owner retires old registration while another native record serves the replacement" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 1, &metrics);
    var old = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(old.send_sock);
    var slot = try owner.adopt(old.recv_sock, &metrics);
    try owner.modify(old.recv_sock, slot, compat.poll.POLL.IN);
    old.trigger();
    owner.unregister(slot);
    var replacement = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(replacement.send_sock);
    slot = try owner.adopt(replacement.recv_sock, &metrics);
    try owner.modify(replacement.recv_sock, slot, 0);
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextReady() == null);
    replacement.trigger();
    try owner.modify(replacement.recv_sock, slot, compat.poll.POLL.IN);
    _ = try owner.wait(100);
    try std.testing.expectEqual(slot, owner.nextReady().?.slot);
    try std.testing.expect(owner.nextReady() == null);
    owner.unregister(slot);
    owner.deinit();
    for (metrics.snapshot().backend_instances) |count| try std.testing.expectEqual(@as(u64, 0), count);
}

test "stream owner rejects missing admission capacity before allocating backend" {
    var metrics: Metrics = .{};
    try std.testing.expectError(error.InvalidCapacity, Owner.init(std.testing.allocator, 0, &metrics));
    for (metrics.snapshot().backend_instances) |count| try std.testing.expectEqual(@as(u64, 0), count);
}

test "stream owner transfers retired socket to another owner without closing it" {
    var metrics: Metrics = .{};
    var source = try Owner.init(std.testing.allocator, 2, &metrics);
    defer source.deinit();
    var target = try Owner.init(std.testing.allocator, 1, &metrics);
    defer target.deinit();
    var pair = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(pair.send_sock);
    const source_slot = try source.adopt(pair.recv_sock, &metrics);
    try source.modify(pair.recv_sock, source_slot, compat.poll.POLL.IN);
    try source.detach(source_slot);
    try std.testing.expect(source.takeDetached(source_slot) == null);
    var transferred: ?compat.socket.socket_t = null;
    for (0..20) |_| {
        _ = try source.wait(100);
        while (source.nextReady()) |_| {}
        transferred = source.takeDetached(source_slot);
        if (transferred != null) break;
    }
    try std.testing.expectEqual(pair.recv_sock, transferred.?);
    source.unregister(source_slot);
    const target_slot = try target.adopt(transferred.?, &metrics);
    defer target.unregister(target_slot);
    try target.modify(transferred.?, target_slot, compat.poll.POLL.IN);
    pair.trigger();
    _ = try target.wait(100);
    try std.testing.expectEqual(target_slot, target.nextReady().?.slot);
    try std.testing.expect(target.nextReady() == null);
    try pair.drain();
}

test "stream owner closes a detached socket when handoff is abandoned" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 1, &metrics);
    defer owner.deinit();
    const pair = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(pair.send_sock);
    const slot = try owner.adopt(pair.recv_sock, &metrics);
    try owner.modify(pair.recv_sock, slot, compat.poll.POLL.IN);
    try owner.detach(slot);
    for (0..20) |_| {
        _ = try owner.wait(100);
        while (owner.nextReady()) |_| {}
        if (owner.loop.watch_count == 0) break;
    }
    try std.testing.expectEqual(@as(usize, 0), owner.loop.watch_count);
    owner.unregister(slot);
    var address = try compat.dns_resolve.parseIpLiteral("127.0.0.1", 0);
    try std.testing.expectError(error.GetSockNameFailed, compat.socket.getsockname(pair.recv_sock, address.sockaddrMut(), &address.len));
}

test "stream owner waits on object deadline without a protocol timeout scan" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 1, &metrics);
    defer owner.deinit();
    const pair = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(pair.send_sock);
    const slot = try owner.adopt(pair.recv_sock, &metrics);
    defer owner.unregister(slot);
    try owner.modify(pair.recv_sock, slot, 0);
    try owner.setDeadline(slot, 0);
    _ = try owner.wait(-1);
    // An unrelated I/O callback refreshing an unchanged deadline cannot starve expiry.
    try owner.setDeadline(slot, 0);
    try std.testing.expectEqual(@as(?usize, slot), owner.nextExpired());
    try std.testing.expect(owner.nextExpired() == null);
    try std.testing.expect(owner.nextReady() == null);
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextExpired() == null);
}

test "stream owner changed deadline revokes an old notification even when restored" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 1, &metrics);
    defer owner.deinit();
    const pair = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(pair.send_sock);
    const slot = try owner.adopt(pair.recv_sock, &metrics);
    defer owner.unregister(slot);
    try owner.modify(pair.recv_sock, slot, 0);
    try owner.setDeadline(slot, 0);
    _ = try owner.wait(0);
    try owner.setDeadline(slot, 1);
    try owner.setDeadline(slot, 0);
    try std.testing.expect(owner.nextExpired() == null);
    _ = try owner.wait(0);
    try owner.setDeadline(slot, null);
    try std.testing.expect(owner.nextExpired() == null);
    _ = try owner.wait(0);
    try std.testing.expect(owner.nextExpired() == null);
}

test "stream owner slot reuse cannot deliver a retired connection timer" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 1, &metrics);
    defer owner.deinit();
    const old = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(old.send_sock);
    var slot = try owner.adopt(old.recv_sock, &metrics);
    try owner.modify(old.recv_sock, slot, 0);
    try owner.setDeadline(slot, 0);
    _ = try owner.wait(0);
    owner.unregister(slot);
    const replacement = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(replacement.send_sock);
    slot = try owner.adopt(replacement.recv_sock, &metrics);
    defer owner.unregister(slot);
    try owner.modify(replacement.recv_sock, slot, 0);
    try owner.setDeadline(slot, 0);
    try std.testing.expect(owner.nextExpired() == null);
    _ = try owner.wait(0);
    try std.testing.expectEqual(@as(?usize, slot), owner.nextExpired());
    try std.testing.expect(owner.nextExpired() == null);
}

test "stream owner readiness survives unchanged refresh but not changed and restored interest" {
    for ([_]bool{ false, true }) |changed| {
        var metrics: Metrics = .{};
        var owner = try Owner.init(std.testing.allocator, 1, &metrics);
        defer owner.deinit();
        var pair = try compat.wakeup.WakeupSocket.init();
        defer compat.socket.close(pair.send_sock);
        const slot = try owner.adopt(pair.recv_sock, &metrics);
        defer owner.unregister(slot);
        try owner.modify(pair.recv_sock, slot, compat.poll.POLL.IN);
        pair.trigger();
        try std.testing.expectEqual(@as(usize, 1), (try owner.wait(100)).ready_count);
        if (changed) try owner.modify(pair.recv_sock, slot, 0);
        try owner.modify(pair.recv_sock, slot, compat.poll.POLL.IN);
        if (changed) {
            try std.testing.expect(owner.nextReady() == null);
            _ = try owner.wait(100);
        }
        const ready = owner.nextReady().?;
        try std.testing.expectEqual(slot, ready.slot);
        try std.testing.expect(ready.flags & compat.poll.POLL.IN != 0);
        try std.testing.expect(owner.nextReady() == null);
        try pair.drain();
    }
}

test "stream owner collected readiness cannot reach a replacement slot or detached socket" {
    for ([_]bool{ false, true }) |detach| {
        var metrics: Metrics = .{};
        var owner = try Owner.init(std.testing.allocator, 1, &metrics);
        defer owner.deinit();
        var old = try compat.wakeup.WakeupSocket.init();
        defer compat.socket.close(old.send_sock);
        var slot = try owner.adopt(old.recv_sock, &metrics);
        try owner.modify(old.recv_sock, slot, compat.poll.POLL.IN);
        old.trigger();
        try std.testing.expectEqual(@as(usize, 1), (try owner.wait(100)).ready_count);
        if (detach) {
            try owner.detach(slot);
            try std.testing.expect(owner.nextReady() == null);
            var transferred: ?compat.socket.socket_t = null;
            for (0..20) |_| {
                _ = try owner.wait(100);
                while (owner.nextReady()) |ready| {
                    try std.testing.expectEqual(slot, ready.slot);
                    transferred = owner.takeDetached(ready.slot);
                }
                if (transferred != null) break;
            }
            try std.testing.expectEqual(old.recv_sock, transferred.?);
            owner.unregister(slot);
            compat.socket.close(transferred.?);
        } else {
            owner.unregister(slot);
            var replacement = try compat.wakeup.WakeupSocket.init();
            defer compat.socket.close(replacement.send_sock);
            slot = try owner.adopt(replacement.recv_sock, &metrics);
            defer owner.unregister(slot);
            try owner.modify(replacement.recv_sock, slot, 0);
            try std.testing.expect(owner.nextReady() == null);
            _ = try owner.wait(0);
            try std.testing.expect(owner.nextReady() == null);
            replacement.trigger();
            try owner.modify(replacement.recv_sock, slot, compat.poll.POLL.IN);
            _ = try owner.wait(100);
            try std.testing.expectEqual(slot, owner.nextReady().?.slot);
            try std.testing.expect(owner.nextReady() == null);
        }
    }
}

test "stream owner read interest observes terminal and paused interest suppresses peer half-close" {
    var metrics: Metrics = .{};
    var owner = try Owner.init(std.testing.allocator, 1, &metrics);
    defer owner.deinit();
    const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
    var peer_open = true;
    defer if (peer_open) compat.socket.close(pair.peer);
    const slot = owner.adopt(pair.local, &metrics) catch |err| {
        compat.socket.close(pair.local);
        return err;
    };
    defer owner.unregister(slot);
    try owner.modify(pair.local, slot, 0);
    try std.testing.expectEqual(@as(usize, 1), try compat.net.send(pair.peer, "x", 0));
    compat.socket.close(pair.peer);
    peer_open = false;
    // Parked connections (interest=0) do not wake on peer half-close so in-flight responses can finish.
    _ = try owner.wait(20);
    try std.testing.expect(owner.nextReady() == null);
    // Re-enabling read interest observes terminal and preserves HUP even after interest changes.
    try owner.modify(pair.local, slot, compat.poll.POLL.IN);
    var terminal = false;
    for (0..8) |_| {
        const batch = try owner.wait(100);
        if (batch.ready_count != 0) {
            try owner.modify(pair.local, slot, 0);
        }
        while (owner.nextReady()) |ready| {
            try std.testing.expectEqual(slot, ready.slot);
            try std.testing.expectEqual(@as(i16, 0), ready.flags & (compat.poll.POLL.IN | compat.poll.POLL.OUT));
            terminal = terminal or ready.flags & compat.poll.POLL.HUP != 0;
        }
        if (terminal) break;
    }
    try std.testing.expect(terminal);
}
