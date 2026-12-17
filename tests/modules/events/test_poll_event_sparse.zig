// Verify portable sparse registrations, wake isolation and acknowledged cross-owner handoff.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Native = wizdns.internals.platform.events_poll.Native;
const Backend = compat.events.EventBackend(Native);

test "poll events: closed sockets report NVAL in single mixed and sparse batches" {
    var live = try compat.wakeup.WakeupSocket.init();
    defer live.deinit();
    const closed = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    compat.socket.close(closed);
    var fds: [66]compat.poll.pollfd = undefined;
    for ([_]usize{ 1, 3, 66 }) |count| {
        @memset(&fds, .{ .fd = compat.poll.INVALID_FD, .events = compat.poll.POLL.IN, .revents = 0 });
        fds[0].fd = closed;
        if (count > 1) fds[count - 1].fd = live.recv_sock;
        try std.testing.expectEqual(@as(usize, 1), try compat.poll.poll(fds[0..count], 0));
        try std.testing.expect(fds[0].revents & compat.poll.POLL.NVAL != 0);
        for (fds[1..count]) |pfd| try std.testing.expectEqual(@as(compat.poll.Revents, 0), pfd.revents);
    }
    // A mixed valid/invalid batch must report POLLNVAL immediately rather than
    // waiting for the timeout (Windows WSAPoll defers the invalid slot once a
    // valid socket is present).
    var mixed = [_]compat.poll.pollfd{
        .{ .fd = closed, .events = @intCast(compat.poll.POLL.IN), .revents = 0 },
        .{ .fd = live.recv_sock, .events = @intCast(compat.poll.POLL.IN), .revents = 0 },
    };
    const started_ns = compat.time.monotonicNs();
    try std.testing.expectEqual(@as(usize, 1), try compat.poll.poll(&mixed, 1000));
    try std.testing.expect(compat.time.monotonicNs() - started_ns < 500 * std.time.ns_per_ms);
    try std.testing.expect(mixed[0].revents & compat.poll.POLL.NVAL != 0);
    try @import("../../support/platform/event_backend.zig").expectInvalidPollInterest(live.recv_sock);
}

test "poll events: terminal-only TCP interest observes EOF without consuming buffered data" {
    const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
    defer compat.socket.close(pair.local);
    var peer_open = true;
    defer if (peer_open) compat.socket.close(pair.peer);
    var native = try Native.init(std.testing.allocator, 2);
    defer native.deinit(std.testing.allocator);
    var state: usize = 0;
    try native.update(pair.local, 1, .{ .terminal = true }, &state);
    try std.testing.expectEqual(@as(usize, 1), try compat.net.send(pair.peer, "x", 0));
    var output: [2]compat.events.NativeEvent = undefined;
    try std.testing.expectEqual(@as(usize, 0), try native.wait(&output, 0));
    compat.socket.close(pair.peer);
    peer_open = false;
    const deadline = compat.time.monotonicNs() + std.time.ns_per_s;
    var terminal = false;
    while (!terminal and compat.time.monotonicNs() < deadline) {
        const count = try native.wait(&output, 100);
        for (output[0..count]) |event| {
            try std.testing.expectEqual(@as(usize, 1), event.key);
            try std.testing.expect(!event.flags.read and !event.flags.write and !event.flags.failed);
            terminal = terminal or event.flags.terminal;
        }
    }
    try std.testing.expect(terminal);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try compat.net.recv(pair.local, &byte, 0));
    try std.testing.expectEqualStrings("x", &byte);
    try std.testing.expectEqual(@as(usize, 0), try compat.net.recv(pair.local, &byte, 0));
    try std.testing.expect(try native.remove(pair.local, 1, &state));
}

test "poll events: sparse native keys retain bounded storage and isolate wake" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var native = try Native.init(failing.allocator(), 128);
    defer native.deinit(failing.allocator());
    var first = try compat.wakeup.WakeupSocket.init();
    defer first.deinit();
    var second = try compat.wakeup.WakeupSocket.init();
    defer second.deinit();
    var first_state: usize = 0;
    var second_state: usize = 0;
    try native.update(first.recv_sock, 96, .{ .read = true }, &first_state);
    try native.update(second.recv_sock, 127, .{ .read = true }, &second_state);
    try native.prepareInput();
    failing.fail_index = failing.alloc_index;
    first.trigger();
    try native.wake();
    var output: [3]compat.events.NativeEvent = undefined;
    var saw_wake = false;
    var saw_first = false;
    const deadline = compat.time.monotonicNs() + std.time.ns_per_s;
    // The UDP datagram and control wake need not become ready in the same batch.
    while (!(saw_wake and saw_first) and compat.time.monotonicNs() < deadline) {
        const count = try native.wait(&output, 100);
        for (output[0..count]) |event| {
            switch (event.key) {
                0 => {
                    try std.testing.expect(!saw_wake);
                    saw_wake = true;
                },
                96 => {
                    try std.testing.expect(!saw_first and event.flags.read);
                    saw_first = true;
                    try first.drain();
                },
                else => return error.UnexpectedReadiness,
            }
        }
    }
    try std.testing.expect(saw_wake and saw_first);
    second.trigger();
    try std.testing.expectEqual(@as(usize, 1), try native.wait(&output, 100));
    try std.testing.expectEqual(@as(usize, 127), output[0].key);
    try std.testing.expect(!failing.has_induced_failure);
    failing.fail_index = std.math.maxInt(usize);
    // Remove a still-readable fd; no stale readiness may survive removal.
    try std.testing.expect(try native.remove(second.recv_sock, 127, &second_state));
    try std.testing.expectEqual(@as(usize, 0), try native.wait(&output, 0));
    try std.testing.expect(try native.remove(first.recv_sock, 96, &first_state));
    try std.testing.expect(!failing.has_induced_failure);
}

test "poll events: retired socket handoff preserves unread data and isolates slot reuse" {
    var source_fixture = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer source_fixture.deinit();
    const source = &source_fixture.backend;
    var target_fixture = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer target_fixture.deinit();
    const target = &target_fixture.backend;
    var moving = try compat.wakeup.WakeupSocket.init();
    defer moving.deinit();
    var replacement = try compat.wakeup.WakeupSocket.init();
    defer replacement.deinit();
    var output: [1]compat.events.Event = undefined;
    try source.register(moving.recv_sock, .{ .slot = 0, .token = 11 }, .{ .read = true });
    moving.trigger();
    try std.testing.expectEqual(@as(usize, 1), try source.wait(&output, 100));
    try std.testing.expectEqual(@as(u64, 11), output[0].ready.token);
    try source.unregister(moving.recv_sock, .{ .slot = 0, .token = 11 });
    try std.testing.expectEqual(@as(usize, 1), try source.wait(&output, 0));
    try std.testing.expectEqual(@as(u64, 11), output[0].detached);
    try source.register(replacement.recv_sock, .{ .slot = 0, .token = 12 }, .{ .read = true });
    try target.register(moving.recv_sock, .{ .slot = 0, .token = 13 }, .{ .read = true });
    try std.testing.expectEqual(@as(usize, 0), try source.wait(&output, 0));
    try std.testing.expectEqual(@as(usize, 1), try target.wait(&output, 100));
    try std.testing.expectEqual(@as(u64, 13), output[0].ready.token);
    try std.testing.expect(output[0].ready.flags.read);
    try moving.drain();
    try source.unregister(replacement.recv_sock, .{ .slot = 0, .token = 12 });
    try target.unregister(moving.recv_sock, .{ .slot = 0, .token = 13 });
    try std.testing.expectEqual(@as(usize, 1), try source.wait(&output, 0));
    try std.testing.expectEqual(@as(u64, 12), output[0].detached);
    try std.testing.expectEqual(@as(usize, 1), try target.wait(&output, 0));
    try std.testing.expectEqual(@as(u64, 13), output[0].detached);
}
