// Capability migration preserves live registrations until native retirement completes.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const events = compat.events;
const Poll = wizdns.internals.platform.events_poll.Native;
const Selection = wizdns.internals.platform.events_select.Selection;

const Delayed = struct {
    pub const kind: events.Kind = .iocp;
    inner: Poll,
    pending: []bool,
    release_removals: bool = false,
    update_failure: ?anyerror = null,
    remove_failure: ?anyerror = null,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Delayed {
        const pending = try allocator.alloc(bool, capacity);
        errdefer allocator.free(pending);
        @memset(pending, false);
        return .{ .inner = try Poll.init(allocator, capacity), .pending = pending };
    }
    pub fn deinit(self: *Delayed, allocator: std.mem.Allocator) void {
        self.inner.deinit(allocator);
        allocator.free(self.pending);
    }
    pub fn update(self: *Delayed, fd: compat.socket.socket_t, key: usize, interest: events.Interest, state: *usize) anyerror!void {
        if (self.update_failure) |failure| return failure;
        try self.inner.update(fd, key, interest, state);
    }
    pub fn remove(self: *Delayed, fd: compat.socket.socket_t, key: usize, state: *usize) anyerror!bool {
        if (state.* == 0) return true;
        if (self.remove_failure) |failure| return failure;
        if (self.pending[key]) return error.DuplicateRemoval;
        const previous_state = state.*;
        _ = try self.inner.remove(fd, key, state);
        state.* = previous_state;
        self.pending[key] = true;
        return false;
    }
    pub fn wait(self: *Delayed, output: []events.NativeEvent, timeout_ms: i32) anyerror!usize {
        if (self.release_removals) {
            var count: usize = 0;
            for (self.pending, 0..) |*pending, key| {
                if (!pending.*) continue;
                output[count] = .{ .key = key, .detached = true };
                pending.* = false;
                count += 1;
                if (count == output.len) break;
            }
            if (count != 0) return count;
        }
        return self.inner.wait(output, timeout_ms);
    }
    pub fn wake(self: *Delayed) !void {
        try self.inner.wake();
    }
};
const Backend = events.EventBackend(Delayed);

test "event migration: completed replacement clears borrowed selection storage and compacts live caller states" {
    var endpoints: [3]compat.wakeup.WakeupSocket = undefined;
    var initialized: usize = 0;
    defer for (endpoints[0..initialized]) |*endpoint| endpoint.deinit();
    for (&endpoints) |*endpoint| {
        endpoint.* = try compat.wakeup.WakeupSocket.init();
        initialized += 1;
    }
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var backend_state = try backend_fixture.initBackend(Backend, failing.allocator(), endpoints.len);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    const selection_records = backend_state.storage.slice().items(.selection);
    try std.testing.expectEqual(@intFromPtr(selection_records.ptr), @intFromPtr(backend.native.records.ptr));
    try std.testing.expectEqual(endpoints.len, backend.native.records.len);
    for (&endpoints, 0..) |*endpoint, i| try backend.register(endpoint.recv_sock, .{ .slot = i, .token = i + 1 }, .{ .read = true });
    backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    try backend.modify(endpoints[0].recv_sock, .{ .slot = 0, .token = 1 }, .{ .read = true });
    try finishMigration(backend);
    try std.testing.expectEqual(0, backend.native.records.len);
    for (selection_records) |record| {
        try std.testing.expect(!record.live);
        try std.testing.expect(record.caller_state == null);
        try std.testing.expectEqual(0, record.state);
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (0..8) |round| {
        const retiring = round % endpoints.len;
        const moved = (retiring + 2) % endpoints.len;
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        try retire(backend, endpoints[retiring].recv_sock, .{ .slot = retiring, .token = retiring + 1 });
        try backend.modify(endpoints[moved].recv_sock, .{ .slot = moved, .token = moved + 1 }, .{ .read = true });
        try backend_fixture.preparePollInput(backend);
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        endpoints[moved].trigger();
        var output: [1]events.Event = undefined;
        const deadline = compat.time.monotonicNs() + std.time.ns_per_s;
        var received = false;
        while (!received) {
            if (compat.time.monotonicNs() >= deadline) return error.Timeout;
            const count = try backend.wait(&output, 100);
            for (output[0..count]) |event| switch (event) {
                .wake => {},
                .ready => |ready| {
                    try std.testing.expectEqual(@as(u64, @intCast(moved + 1)), ready.token);
                    try std.testing.expect(ready.flags.read);
                    received = true;
                },
                .detached => return error.UnexpectedRetirement,
            };
        }
        try endpoints[moved].drain();
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        try backend.register(endpoints[retiring].recv_sock, .{ .slot = retiring, .token = retiring + 1 }, .{ .read = true });
    }
    for (&endpoints, 0..) |*endpoint, i| try retire(backend, endpoint.recv_sock, .{ .slot = i, .token = i + 1 });
    try std.testing.expect(!failing.has_induced_failure);
}

fn finishMigration(backend: *Backend) !void {
    if (backend.native.implementation == .preferred) backend.native.implementation.preferred.release_removals = true;
    var output: [1]events.Event = undefined;
    for (0..16) |_| {
        if (backend.native.implementation == .poll) return;
        const count = try backend.wait(&output, 0);
        if (count != 0) try std.testing.expect(output[0] != .detached);
    }
    return error.MigrationDidNotFinish;
}

fn retire(backend: *Backend, fd: compat.socket.socket_t, id: events.RegistrationId) !void {
    try backend.unregister(fd, id);
    if (backend.native.implementation == .preferred) backend.native.implementation.preferred.release_removals = true;
    var output: [1]events.Event = undefined;
    for (0..16) |_| {
        const count = try backend.wait(&output, 0);
        if (count != 0 and output[0] == .detached) {
            try std.testing.expectEqual(id.token, output[0].detached);
            return;
        }
    }
    return error.RetirementDidNotFinish;
}

test "event migration: unsupported first registration becomes usable on poll" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = 91 }, .{ .read = true });
    try finishMigration(backend);
    try std.testing.expectEqual(error.UnsupportedSocketProvider, backend.native.fallback_reason.?);
    endpoint.trigger();
    var output: [2]events.Event = undefined;
    var ready = false;
    for (0..4) |_| {
        const count = try backend.wait(&output, 100);
        for (output[0..count]) |event| switch (event) {
            .ready => |value| {
                try std.testing.expectEqual(@as(u64, 91), value.token);
                ready = value.flags.read;
            },
            .wake => {},
            .detached => return error.UnexpectedRetirement,
        };
        if (ready) break;
    }
    try std.testing.expect(ready);
    try retire(backend, endpoint.recv_sock, .{ .slot = 0, .token = 91 });
    try endpoint.drain();
}

test "event migration: active tokens and changed interests survive delayed native removal" {
    var first = try compat.wakeup.WakeupSocket.init();
    defer first.deinit();
    var second = try compat.wakeup.WakeupSocket.init();
    defer second.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 2);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.register(first.recv_sock, .{ .slot = 0, .token = 13 }, .{ .read = true });
    backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    try backend.register(second.recv_sock, .{ .slot = 1, .token = 27 }, .{ .read = true });
    try std.testing.expect(backend.native.implementation == .preferred);
    try std.testing.expectEqual(events.Kind.iocp, backend.info().kind);
    try std.testing.expect(backend.info().migrating);
    try std.testing.expectEqual(error.UnsupportedSocketProvider, backend.info().fallback_reason.?);
    try backend.modify(first.recv_sock, .{ .slot = 0, .token = 13 }, .{ .terminal = true });
    first.trigger();
    second.trigger();
    var output: [1]events.Event = undefined;
    const before = try backend.wait(&output, 0);
    if (before != 0) try std.testing.expect(output[0] == .wake);
    try finishMigration(backend);
    try std.testing.expectEqual(Poll.kind, backend.info().kind);
    try std.testing.expect(!backend.info().migrating);
    var saw_second = false;
    for (0..4) |_| {
        const count = try backend.wait(&output, 100);
        if (count != 0 and output[0] == .ready) {
            try std.testing.expectEqual(@as(u64, 27), output[0].ready.token);
            saw_second = true;
            break;
        }
    }
    try std.testing.expect(saw_second);
    try second.drain();
    try backend.modify(first.recv_sock, .{ .slot = 0, .token = 13 }, .{ .read = true });
    var saw_first = false;
    for (0..4) |_| {
        const count = try backend.wait(&output, 100);
        if (count != 0 and output[0] == .ready) {
            try std.testing.expectEqual(@as(u64, 13), output[0].ready.token);
            saw_first = true;
            break;
        }
    }
    try std.testing.expect(saw_first);
    try retire(backend, first.recv_sock, .{ .slot = 0, .token = 13 });
    try retire(backend, second.recv_sock, .{ .slot = 1, .token = 27 });
    try first.drain();
}

test "event migration: unregister waits for old acknowledgement and permits safe slot reuse" {
    var first = try compat.wakeup.WakeupSocket.init();
    defer first.deinit();
    var second = try compat.wakeup.WakeupSocket.init();
    defer second.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 2);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.register(first.recv_sock, .{ .slot = 0, .token = 41 }, .{ .read = true });
    backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    try backend.register(second.recv_sock, .{ .slot = 1, .token = 42 }, .{ .read = true });
    try backend.unregister(first.recv_sock, .{ .slot = 0, .token = 41 });
    try backend.unregister(first.recv_sock, .{ .slot = 0, .token = 41 });
    var output: [1]events.Event = undefined;
    const before = try backend.wait(&output, 0);
    if (before != 0) try std.testing.expect(output[0] != .detached);
    try std.testing.expectError(error.DuplicateRegistration, backend.register(first.send_sock, .{ .slot = 0, .token = 43 }, .{ .read = true }));
    backend.native.implementation.preferred.release_removals = true;
    var detached_count: usize = 0;
    for (0..8) |_| {
        const count = try backend.wait(&output, 0);
        if (count != 0 and output[0] == .detached) {
            try std.testing.expectEqual(@as(u64, 41), output[0].detached);
            detached_count += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 1), detached_count);
    try std.testing.expect(backend.native.implementation == .poll);
    try backend.register(first.recv_sock, .{ .slot = 0, .token = 43 }, .{ .read = true });
    first.trigger();
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
    try std.testing.expectEqual(@as(u64, 43), output[0].ready.token);
    try retire(backend, first.recv_sock, .{ .slot = 0, .token = 43 });
    try retire(backend, second.recv_sock, .{ .slot = 1, .token = 42 });
    try first.drain();
}

test "event migration: operational update failure preserves preferred backend" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = 7 }, .{ .read = true });
    backend.native.implementation.preferred.update_failure = error.SystemResources;
    try std.testing.expectError(error.SystemResources, backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = 7 }, .{ .write = true }));
    try std.testing.expect(backend.native.implementation == .preferred);
    try std.testing.expect(backend.native.fallback_reason == null);
    endpoint.trigger();
    var output: [1]events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
    try std.testing.expect(output[0].ready.flags.read);
    try retire(backend, endpoint.recv_sock, .{ .slot = 0, .token = 7 });
}

test "event migration: native retirement failure propagates without destroying preferred backend" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var records: [2]Selection(Delayed).Record = undefined;
    var selected = try Selection(Delayed).init(std.testing.allocator, &records, null);
    defer selected.deinit(std.testing.allocator);
    var state: usize = 0;
    try selected.update(endpoint.recv_sock, 1, .{ .read = true }, &state);
    selected.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    selected.implementation.preferred.remove_failure = error.EventRegistrationFailed;
    try std.testing.expectError(error.EventRegistrationFailed, selected.update(endpoint.recv_sock, 1, .{ .write = true }, &state));
    try std.testing.expect(selected.implementation == .preferred);
    try std.testing.expect(state != 0);
    try selected.wake();
    var output: [1]events.NativeEvent = undefined;
    try std.testing.expectError(error.EventRegistrationFailed, selected.wait(&output, 0));
    endpoint.trigger();
    // The failed retirement leaves the original socket registration usable.
    var saw_read = false;
    for (0..4) |_| {
        const count = try selected.implementation.preferred.wait(&output, 100);
        if (count != 0 and output[0].key == 1) {
            saw_read = output[0].flags.read;
            break;
        }
    }
    try std.testing.expect(saw_read);
    try endpoint.drain();
    // Fixture-only teardown: production treats uncertain retirement as fatal.
    selected.implementation.preferred.remove_failure = null;
    _ = try selected.remove(endpoint.recv_sock, 1, &state);
    selected.implementation.preferred.release_removals = true;
    try std.testing.expectEqual(@as(usize, 1), try selected.implementation.preferred.wait(&output, 0));
    try std.testing.expect(output[0].detached);
}

fn fallbackAllocation(allocator: std.mem.Allocator) !void {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    const id: events.RegistrationId = .{ .slot = 0, .token = 61 };
    try backend.register(endpoint.recv_sock, id, .{ .read = true });
    defer retire(backend, endpoint.recv_sock, id) catch unreachable;
    try backend.native.implementation.preferred.inner.prepareInput();
    backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    backend.modify(endpoint.recv_sock, id, .{ .write = true }) catch |err| {
        if (err != error.OutOfMemory) return err;
        try std.testing.expect(backend.native.implementation == .preferred);
        try std.testing.expect(backend.native.fallback_reason == null);
        try std.testing.expect(!backend.native.records[0].in_replacement);
        endpoint.trigger();
        try compat.net.waitReadable(endpoint.recv_sock, 1000);
        var output: [1]events.Event = undefined;
        try std.testing.expectEqual(1, try backend.wait(&output, 100));
        try std.testing.expectEqual(id.token, output[0].ready.token);
        try std.testing.expect(output[0].ready.flags.read);
        try endpoint.drain();
        return err;
    };
    try finishMigration(backend);
}

test "event migration: every preparation allocation rolls back before preferred retirement" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, fallbackAllocation, .{});
}

test "event migration: publishers remain valid across native replacement" {
    const Publisher = struct {
        fn run(backend: *Backend, started: *std.Io.Event, stop: *std.atomic.Value(bool), failed: *std.atomic.Value(bool)) void {
            started.set(std.testing.io);
            while (!stop.load(.acquire)) backend.wake() catch {
                failed.store(true, .release);
                return;
            };
        }
    };
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = 9 }, .{ .read = true });
    var started: std.Io.Event = .unset;
    var stop = std.atomic.Value(bool).init(false);
    var failed = std.atomic.Value(bool).init(false);
    {
        const thread = try std.Thread.spawn(.{}, Publisher.run, .{ backend, &started, &stop, &failed });
        defer {
            stop.store(true, .release);
            thread.join();
        }
        try started.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
        backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
        try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = 9 }, .{ .read = true });
        try finishMigration(backend);
        try backend.wake();
        var output: [1]events.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expect(output[0] == .wake);
    }
    try std.testing.expect(!failed.load(.acquire));
    try retire(backend, endpoint.recv_sock, .{ .slot = 0, .token = 9 });
}

test "event migration: owner retains socket ownership until explicit close after fallback" {
    const Owner = wizdns.runtime.owner_loop.OwnerLoop(Backend, void);
    var metrics: wizdns.runtime.wait_metrics.WaitMetrics = .{};
    var loop = try Owner.init(std.testing.allocator, 1, 2);
    defer loop.deinit();
    loop.attachWaitMetrics(&metrics);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().backend_instances[@backingInt(wizdns.runtime.wait_metrics.Backend.iocp)]);
    const object = try loop.createObject();
    var first = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(first.send_sock);
    var second = try compat.wakeup.WakeupSocket.init();
    defer compat.socket.close(second.send_sock);
    const first_watch = try loop.adoptSocket(object, first.recv_sock);
    const second_watch = try loop.adoptSocket(object, second.recv_sock);
    try loop.setInterest(first_watch, .{ .read = true });
    loop.backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    try loop.setInterest(second_watch, .{ .read = true });
    const native_index = @backingInt(wizdns.runtime.wait_metrics.Backend.iocp);
    const reason_index = @backingInt(wizdns.runtime.wait_metrics.Fallback.unsupported_provider);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().migrating_instances[native_index]);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().fallback_reasons[reason_index]);
    loop.backend.native.implementation.preferred.release_removals = true;
    for (0..8) |_| {
        _ = try loop.wait(0);
        while (try loop.nextWatchEvent(object)) |event| try std.testing.expect(event.result != .closed);
        if (loop.backend.native.implementation == .poll) break;
    }
    try std.testing.expect(loop.backend.native.implementation == .poll);
    const poll_index = @backingInt(wizdns.runtime.wait_metrics.poll_backend);
    try std.testing.expectEqual(@as(u64, 0), metrics.snapshot().backend_instances[@backingInt(wizdns.runtime.wait_metrics.Backend.iocp)]);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().backend_instances[poll_index]);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().fallback_instances[poll_index]);
    for (metrics.snapshot().migrating_instances) |value| try std.testing.expectEqual(@as(u64, 0), value);
    try std.testing.expectEqual(@as(u64, 1), metrics.snapshot().fallback_reasons[reason_index]);
    try std.testing.expectEqual(first.recv_sock, try loop.borrowSocket(first_watch));
    try std.testing.expectEqual(second.recv_sock, try loop.borrowSocket(second_watch));
    first.trigger();
    second.trigger();
    var first_ready = false;
    var second_ready = false;
    for (0..8) |_| {
        _ = try loop.wait(100);
        while (loop.nextReady()) |_| {}
        while (try loop.nextWatchEvent(object)) |event| {
            try std.testing.expect(event.result == .ready);
            try std.testing.expect(event.result.ready.read);
            if (std.meta.eql(event.id, first_watch)) first_ready = true;
            if (std.meta.eql(event.id, second_watch)) second_ready = true;
        }
        if (first_ready and second_ready) break;
    }
    try std.testing.expect(first_ready and second_ready);
    try first.drain();
    try second.drain();
    try loop.closeSocket(first_watch);
    try loop.closeSocket(second_watch);
    var closed: usize = 0;
    for (0..8) |_| {
        _ = try loop.wait(0);
        while (try loop.nextWatchEvent(object)) |event| {
            try std.testing.expect(event.result == .closed);
            closed += 1;
        }
        if (closed == 2) break;
    }
    try std.testing.expectEqual(@as(usize, 2), closed);
    try loop.releaseObject(object);
}

test "event migration: preexisting removal and new registrations preserve slot generations" {
    var endpoints: [5]compat.wakeup.WakeupSocket = undefined;
    var initialized: usize = 0;
    defer for (endpoints[0..initialized]) |*endpoint| endpoint.deinit();
    for (&endpoints) |*endpoint| {
        endpoint.* = try compat.wakeup.WakeupSocket.init();
        initialized += 1;
    }
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 4);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.register(endpoints[0].recv_sock, .{ .slot = 0, .token = 101 }, .{ .read = true });
    try backend.register(endpoints[1].recv_sock, .{ .slot = 1, .token = 102 }, .{ .read = true });
    try backend.unregister(endpoints[0].recv_sock, .{ .slot = 0, .token = 101 });
    backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    // Delayed.remove rejects a duplicate request, including the pending 101 removal.
    try backend.register(endpoints[2].recv_sock, .{ .slot = 2, .token = 103 }, .{ .read = true });
    try backend.register(endpoints[3].recv_sock, .{ .slot = 3, .token = 104 }, .{ .read = true });
    try backend.unregister(endpoints[3].recv_sock, .{ .slot = 3, .token = 104 });
    var output: [1]events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 0));
    try std.testing.expectEqual(@as(u64, 104), output[0].detached);
    try std.testing.expect(backend.info().migrating);
    backend.native.implementation.preferred.release_removals = true;
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 0));
    try std.testing.expectEqual(@as(u64, 101), output[0].detached);
    try std.testing.expect(backend.native.implementation == .preferred);
    backend.native.implementation.preferred.release_removals = false;
    // Reuse the acknowledged native slot while token 102 still awaits REMOVE.
    try backend.register(endpoints[4].recv_sock, .{ .slot = 0, .token = 105 }, .{ .read = true });
    try std.testing.expect(backend.info().migrating);
    try finishMigration(backend);
    const live_indices = [_]usize{ 1, 2, 4 };
    const tokens = [_]u64{ 102, 103, 105 };
    for (live_indices) |index| endpoints[index].trigger();
    var seen = @as([tokens.len]bool, @splat(false));
    for (0..8) |_| {
        const count = try backend.wait(&output, 100);
        if (count == 0) continue;
        switch (output[0]) {
            .wake => {},
            .detached => return error.UnexpectedRetirement,
            .ready => |ready| {
                var matched = false;
                for (tokens, 0..) |token, index| {
                    if (ready.token != token) continue;
                    seen[index] = true;
                    matched = true;
                    try endpoints[live_indices[index]].drain();
                    break;
                }
                try std.testing.expect(matched);
            },
        }
        if (seen[0] and seen[1] and seen[2]) break;
    }
    for (seen) |ready| try std.testing.expect(ready);
    for (live_indices, tokens, [_]usize{ 1, 2, 0 }) |index, token, slot| try retire(backend, endpoints[index].recv_sock, .{ .slot = slot, .token = token });
    try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
}

test "event migration: an unconsumed coalesced wake transfers and rearms on replacement" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = 71 }, .{ .read = true });
    for (0..64) |_| try backend.wake();
    backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = 71 }, .{ .read = true });
    // The fixture returns REMOVE before its queued wake, so migration must carry it.
    try finishMigration(backend);
    var output: [1]events.Event = undefined;
    for (0..3) |_| {
        try backend.wake();
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expect(output[0] == .wake);
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
    }
    try retire(backend, endpoint.recv_sock, .{ .slot = 0, .token = 71 });
}

fn finishBorrowedOwner(loop: anytype, object: wizdns.runtime.owner_loop.ObjectId, watch: ?wizdns.runtime.owner_loop.WatchId) void {
    if (watch) |id| {
        loop.detachSocket(id) catch unreachable;
        if (loop.backend.native.implementation == .preferred) loop.backend.native.implementation.preferred.release_removals = true;
        while (loop.watch_count != 0) {
            _ = loop.wait(0) catch unreachable;
            while (loop.nextReady()) |ready| while (loop.nextWatchEvent(ready.id) catch unreachable) |event| {
                std.debug.assert(event.result == .detached);
            };
        }
    }
    loop.releaseObject(object) catch unreachable;
    loop.deinit();
}

test "event migration: shared selection migrates and clears only its owner while another native registration remains live" {
    const Loop = wizdns.runtime.owner_loop.OwnerLoop(Backend, void);
    var first_endpoint = try compat.wakeup.WakeupSocket.init();
    defer first_endpoint.deinit();
    var second_endpoint = try compat.wakeup.WakeupSocket.init();
    defer second_endpoint.deinit();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Loop.Storage.init(failing.allocator(), 2, 3);
    defer storage.deinit();
    var first = try Loop.initShared(failing.allocator(), &storage);
    const first_object = first.createObject() catch |err| {
        first.deinit();
        return err;
    };
    var first_watch: ?wizdns.runtime.owner_loop.WatchId = null;
    defer finishBorrowedOwner(&first, first_object, first_watch);
    var second = try Loop.initShared(failing.allocator(), &storage);
    const second_object = second.createObject() catch |err| {
        second.deinit();
        return err;
    };
    var second_watch: ?wizdns.runtime.owner_loop.WatchId = null;
    defer finishBorrowedOwner(&second, second_object, second_watch);
    first_watch = try first.adoptSocket(first_object, first_endpoint.recv_sock);
    second_watch = try second.adoptSocket(second_object, second_endpoint.recv_sock);
    try first.setInterest(first_watch.?, .{ .read = true });
    try second.setInterest(second_watch.?, .{ .read = true });
    const second_record = &storage.watch_columns.items(.selection)[second_watch.?.slot];
    const second_state = second_record.state;
    const second_caller = second_record.caller_state;
    first.backend.native.implementation.preferred.update_failure = error.UnsupportedSocketProvider;
    try first.setInterest(first_watch.?, .{ .write = true });
    try std.testing.expect(first.backend.info().migrating);
    first.backend.native.implementation.preferred.release_removals = true;
    _ = try first.wait(0);
    while (first.nextReady()) |_| {}
    try std.testing.expectEqual(Poll.kind, first.backend.info().kind);
    try std.testing.expect(!first.backend.info().migrating);
    try std.testing.expectEqual(0, first.backend.native.records.len);
    try std.testing.expect(second_record.live);
    try std.testing.expectEqual(second_state, second_record.state);
    try std.testing.expectEqual(second_caller, second_record.caller_state);
    try std.testing.expectEqual(events.Kind.iocp, second.backend.info().kind);
    try std.testing.expectError(error.InvalidEventRegistration, first.backend.native.update(second_endpoint.recv_sock, second_watch.?.slot + 1, .{ .write = true }, second_caller.?));
    try std.testing.expectError(error.InvalidEventRegistration, first.backend.native.remove(second_endpoint.recv_sock, second_watch.?.slot + 1, second_caller.?));
    try std.testing.expectEqual(second_state, second_record.state);
    try second.backend.native.implementation.preferred.inner.prepareInput();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    second_endpoint.trigger();
    try compat.net.waitReadable(second_endpoint.recv_sock, 1000);
    var read = false;
    const until = compat.time.monotonicNs() + std.time.ns_per_s;
    while (!read) {
        if (compat.time.monotonicNs() >= until) return error.ReadinessTimeout;
        _ = try second.wait(100);
        while (second.nextReady()) |ready| while (try second.nextWatchEvent(ready.id)) |event| {
            try std.testing.expect(event.result == .ready);
            try std.testing.expectEqual(second_watch.?, event.id);
            read = read or event.result.ready.read;
        };
    }
    try second_endpoint.drain();
    try std.testing.expect(!failing.has_induced_failure);
}
