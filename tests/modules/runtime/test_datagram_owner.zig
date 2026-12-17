// Datagram owners preserve read/write continuation, wake delivery and socket retirement.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Owner = wizdns.internals.runtime.listener.datagram_owner.Owner;
const Source = wizdns.internals.runtime.stop_source.Source;
const Subscription = wizdns.internals.runtime.stop_source.Subscription;
const WaitMetrics = wizdns.runtime.wait_metrics.WaitMetrics;

test "datagram owner: native packet readiness, interest continuation and explicit wake" {
    try compat.signal.init();
    defer compat.signal.deinit();
    var source: Source = .{};
    defer source.deinit();
    var metrics: WaitMetrics = .{};
    var packets = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(packets.send_sock);
    var adopted = false;
    defer if (!adopted) compat.socket.close(packets.recv_sock);
    var owner = try Owner.init(std.testing.allocator, &source, &metrics);
    defer owner.deinit();
    try owner.adopt(packets.recv_sock);
    adopted = true;
    try std.testing.expectEqual(@as(usize, 1), owner.loop.watch_count);
    try std.testing.expect((try owner.wait(true, false, 0)).socket_readable);
    try std.testing.expect((try owner.wait(true, false, 0)).timed_out);

    packets.trigger();
    try std.testing.expect((try owner.wait(true, false, 100)).socket_readable);
    try packets.drain();
    const write = try owner.wait(true, true, 100);
    try std.testing.expect(write.socket_readable);
    try std.testing.expect(write.socket_writable);
    _ = try owner.wait(true, false, 0);
    owner.trigger();
    const wake = try owner.wait(true, false, 100);
    try std.testing.expect(wake.wakeup_readable);
    try std.testing.expect(!wake.socket_writable);
    try std.testing.expect(metrics.snapshot().calls >= 6);
    try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().backend_calls[0]);
    var attributed: u64 = 0;
    for (metrics.snapshot().backend_calls) |count| attributed += count;
    try std.testing.expectEqual(metrics.snapshot().calls, attributed);

    const other = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(other);
    try std.testing.expectError(error.InvalidOwnerState, owner.adopt(other));
    try compat.socket.setNonBlocking(other, true);
}

test "datagram owner: stop wakes running wait and draining revokes socket work" {
    try compat.signal.init();
    defer compat.signal.deinit();
    var source: Source = .{};
    defer source.deinit();
    var metrics: WaitMetrics = .{};
    var packets = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(packets.send_sock);
    var adopted = false;
    defer if (!adopted) compat.socket.close(packets.recv_sock);
    var owner = try Owner.init(std.testing.allocator, &source, &metrics);
    defer owner.deinit();
    try owner.adopt(packets.recv_sock);
    adopted = true;
    var subscription: Subscription = .{};
    source.subscribe(&subscription, &owner, Owner.notify);
    defer source.unsubscribe(&subscription);
    _ = try owner.wait(true, true, 0);
    source.stop();
    const stopped = try owner.wait(true, true, 100);
    try std.testing.expect(stopped.stop_requested);
    try std.testing.expect(stopped.wakeup_readable);
    packets.trigger();
    owner.trigger();
    try std.testing.expect((try owner.wait(false, false, -1)).wakeup_readable);
    try std.testing.expect(!(try owner.wait(false, false, 0)).socket_readable);
    // The pending ingress packet is untouched while publications drain.
    var byte: [1]u8 = undefined;
    try compat.net.waitReadable(packets.recv_sock, 1000);
    try std.testing.expectEqual(@as(usize, 1), try compat.net.recv(packets.recv_sock, &byte, 0));
    owner.trigger();
    try std.testing.expect((try owner.wait(false, false, -1)).wakeup_readable);
}

test "datagram owner: wake-only lifecycle retires without an adopted socket" {
    var source: Source = .{};
    defer source.deinit();
    var metrics: WaitMetrics = .{};
    var owner = try Owner.init(std.testing.allocator, &source, &metrics);
    defer owner.deinit();
    owner.trigger();
    try std.testing.expect(try owner.loop.wait(-1));
    while (owner.loop.nextReady()) |_| unreachable;
    try std.testing.expectEqual(@as(usize, 0), owner.loop.watch_count);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().fd_samples);
}

test "datagram owner reports a live backend before first wait and removes it on destruction" {
    var source: Source = .{};
    defer source.deinit();
    var metrics: WaitMetrics = .{};
    {
        var owner = try Owner.init(std.testing.allocator, &source, &metrics);
        defer owner.deinit();
        var count: u64 = 0;
        for (metrics.snapshot().backend_instances) |value| count += value;
        try std.testing.expectEqual(@as(u64, 1), count);
        try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().backend_instances[0]);
        try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().calls);
    }
    for (metrics.snapshot().backend_instances) |value| try std.testing.expectEqual(@as(u64, 0), value);
}
