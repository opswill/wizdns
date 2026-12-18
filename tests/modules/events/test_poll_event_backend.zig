// Portable poll fallback preserves wakeups, fair readiness and explicit retirement.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const events = compat.events;
const Backend = events.EventBackend(wizdns.internals.platform.events_poll.Native);

fn allSeen(seen: []const bool) bool {
    for (seen) |ready| if (!ready) return false;
    return true;
}

test "poll events: idle owners wake and concurrent publishers coalesce" {
    const Publisher = struct {
        fn run(backend: *Backend, failed: *std.atomic.Value(bool)) void {
            for (0..128) |_| backend.wake() catch {
                failed.store(true, .release);
                return;
            };
        }
    };
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    var output: [1]events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
    var failed = std.atomic.Value(bool).init(false);
    {
        const first = try std.Thread.spawn(.{}, Publisher.run, .{ backend, &failed });
        defer first.join();
        const second = try std.Thread.spawn(.{}, Publisher.run, .{ backend, &failed });
        defer second.join();
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 1000));
        try std.testing.expect(output[0] == .wake);
    }
    try std.testing.expect(!failed.load(.acquire));
    // Repeated publications, including any left after the concurrent drain,
    // occupy one notification and do not keep an idle owner runnable.
    for (0..64) |_| try backend.wake();
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 1000));
    try std.testing.expect(output[0] == .wake);
    try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
    try std.testing.expectError(error.EmptyEventBuffer, backend.wait(&.{}, 0));
}

test "poll events: bounded output rotates across continuously ready sockets and wake" {
    var endpoints: [3]compat.wakeup.WakeupSocket = undefined;
    var initialized: usize = 0;
    defer for (endpoints[0..initialized]) |*endpoint| endpoint.deinit();
    for (&endpoints) |*endpoint| {
        endpoint.* = try compat.wakeup.WakeupSocket.init();
        initialized += 1;
    }
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, endpoints.len);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    var registered: usize = 0;
    errdefer {
        // Retire registrations before deinit so a failed assertion reports its
        // own error instead of the backend's deinit invariant.
        for (endpoints[0..registered], 0..) |*endpoint, index| backend.unregister(endpoint.recv_sock, .{ .slot = index, .token = index }) catch {};
        var drain: [1]events.Event = undefined;
        while (registered != 0) {
            const count = backend.wait(&drain, 0) catch break;
            if (count == 0) break;
            if (drain[0] == .detached) registered -= 1;
        }
    }
    for (&endpoints, 0..) |*endpoint, index| {
        try backend.register(endpoint.recv_sock, .{ .slot = index, .token = index }, .{ .read = true });
        registered += 1;
        endpoint.trigger();
    }
    var seen = @as([endpoints.len]bool, @splat(false));
    var woke = false;
    var output: [1]events.Event = undefined;
    try backend.wake();
    // Loopback wakeups are asynchronous on some hosts; a continuously ready
    // endpoint may be rotated in again before the wake notification arrives.
    const deadline = compat.time.monotonicNs() + 2 * std.time.ns_per_s;
    while (!woke or !allSeen(&seen)) {
        if (compat.time.monotonicNs() >= deadline) return error.PollEventTimeout;
        if (try backend.wait(&output, 100) == 0) continue;
        switch (output[0]) {
            .wake => woke = true,
            .ready => |ready| {
                try std.testing.expect(ready.flags.read);
                seen[@intCast(ready.token)] = true;
            },
            .detached => return error.UnexpectedRetirement,
        }
    }
    for (&endpoints, 0..) |*endpoint, index| try backend.unregister(endpoint.recv_sock, .{ .slot = index, .token = index });
    registered = 0;
    for (0..endpoints.len) |_| {
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 0));
        try std.testing.expect(output[0] == .detached);
    }
}

test "poll events: interest withdrawal and retired slot reuse never leak stale tokens" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    var output: [1]events.Event = undefined;
    for (0..8) |generation| {
        const token: u64 = std.math.maxInt(u64) - @as(u64, generation);
        try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = token }, .{ .read = true });
        endpoint.trigger();
        try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = token }, .{ .terminal = true });
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
        try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = token }, .{ .read = true });
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expectEqual(token, output[0].ready.token);
        try backend.unregister(endpoint.recv_sock, .{ .slot = 0, .token = token });
        try backend.unregister(endpoint.recv_sock, .{ .slot = 0, .token = token });
        try std.testing.expectError(error.CapacityExceeded, backend.register(endpoint.send_sock, .{ .slot = 1, .token = 17 }, .{ .read = true }));
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 0));
        try std.testing.expectEqual(token, output[0].detached);
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
        // The caller still owns the socket after its registration is retired.
        try endpoint.drain();
    }
}

fn initializeAndRelease(allocator: std.mem.Allocator) !void {
    var backend_state = try backend_fixture.initBackend(Backend, allocator, 2);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.wake();
    var output: [1]events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
}

test "poll events: all initialization allocations roll back and zero capacity is rejected" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initializeAndRelease, .{});
    try std.testing.expectError(error.InvalidCapacity, backend_fixture.initBackend(Backend, std.testing.allocator, 0));
}
