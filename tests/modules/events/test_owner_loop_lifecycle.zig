// Owner socket ownership, asynchronous retirement, stale events and scheduling regressions.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const owner = wizdns.runtime.owner_loop;
const events = compat.events;
const death = @import("../../support/core/death_test.zig");
const PollBackend = events.EventBackend(wizdns.internals.platform.events_poll.Native);

const DelayedBackend = struct {
    pub const Record = void;
    pub const NativeRecord = void;
    queued: [8]events.Event = undefined,
    count: usize = 0,
    token: u64 = 0,
    remove_count: usize = 0,
    fail_register: bool = false,
    fail_modify: bool = false,
    fail_wait: bool = false,
    fail_remove: bool = false,
    interest: events.Interest = .{},
    pub fn init(_: std.mem.Allocator, _: []Record, _: []NativeRecord, _: ?events.SharedOwnership) !DelayedBackend {
        return .{};
    }
    pub fn deinit(_: *DelayedBackend) void {}
    pub fn register(self: *DelayedBackend, _: compat.socket.socket_t, id: events.RegistrationId, interest: events.Interest) !void {
        self.token = id.token;
        self.interest = interest;
        if (self.fail_register) return error.InjectedRegistrationFailure;
    }
    pub fn modify(self: *DelayedBackend, _: compat.socket.socket_t, _: events.RegistrationId, interest: events.Interest) !void {
        if (self.fail_modify) return error.InjectedModificationFailure;
        self.interest = interest;
    }
    pub fn unregister(self: *DelayedBackend, _: compat.socket.socket_t, _: events.RegistrationId) !void {
        self.remove_count += 1;
        if (self.fail_remove) return error.InjectedRemovalFailure;
    }
    pub fn wait(self: *DelayedBackend, output: []events.Event, _: i32) !usize {
        if (self.fail_wait) return error.InjectedWaitFailure;
        const n = @min(output.len, self.count);
        @memcpy(output[0..n], self.queued[0..n]);
        @memmove(self.queued[0 .. self.count - n], self.queued[n..self.count]);
        self.count -= n;
        return n;
    }
    pub fn wake(_: *DelayedBackend) !void {}
    fn push(self: *DelayedBackend, event: events.Event) void {
        self.queued[self.count] = event;
        self.count += 1;
    }
};

fn newSocket() !compat.socket.socket_t {
    return compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
}

fn expectClosed(loop: anytype, object: owner.ObjectId, watch: owner.WatchId) !void {
    const event = (try loop.nextWatchEvent(object)).?;
    try std.testing.expectEqual(watch, event.id);
    try std.testing.expect(event.result == .closed);
    try std.testing.expectEqual(@as(?owner.WatchEvent, null), try loop.nextWatchEvent(object));
}

test "owner: failed adoption retains caller ownership and adopted close is deferred" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const fd = try newSocket();
    const watch = try loop.adoptSocket(object, fd);
    try std.testing.expectError(error.DuplicateSocket, loop.adoptSocket(object, fd));
    const extra = try newSocket();
    defer compat.socket.close(extra);
    try std.testing.expectError(error.CapacityExceeded, loop.adoptSocket(object, extra));
    try std.testing.expect(loop.objectForSocket(extra) == null);
    try std.testing.expectEqual(object, loop.objectForSocket(fd).?);
    try compat.socket.setNonBlocking(extra, true);
    try loop.closeSocket(watch);
    try loop.closeSocket(watch);
    try std.testing.expectError(error.SocketClosing, loop.borrowSocket(watch));
    try std.testing.expectError(error.ObjectHasWatches, loop.releaseObject(object));
    try compat.socket.setNonBlocking(fd, true);
    try std.testing.expectEqual(@as(usize, 0), loop.backend.remove_count);
    _ = try loop.wait(0);
    try expectClosed(&loop, object, watch);
    try loop.releaseObject(object);
    try std.testing.expect(loop.nextReady() == null);
}

test "owner: failed registration and delayed retirement suppress late readiness" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const fd = try newSocket();
    const watch = try loop.adoptSocket(object, fd);
    loop.backend.fail_register = true;
    try std.testing.expectError(error.InjectedRegistrationFailure, loop.setInterest(watch, .{ .read = true }));
    try std.testing.expectEqual(object, loop.objectForSocket(fd).?);
    try std.testing.expectError(error.SocketClosing, loop.borrowSocket(watch));
    try std.testing.expectError(error.SocketClosing, loop.setInterest(watch, .{ .read = true }));
    const token = loop.backend.token;
    try loop.closeSocket(watch);
    try loop.closeSocket(watch);
    try std.testing.expectEqual(@as(usize, 1), loop.backend.remove_count);
    loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true } } });
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try std.testing.expectEqual(object, loop.objectForSocket(fd).?);
    try std.testing.expect((try loop.nextWatchEvent(object)) == null);
    loop.backend.push(.{ .detached = token });
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady().?.reasons.closed);
    try std.testing.expect(loop.objectForSocket(fd) == null);
    try expectClosed(&loop, object, watch);
    try loop.releaseObject(object);

    const replacement = try loop.createObject();
    const replacement_watch = try loop.adoptSocket(replacement, try newSocket());
    try std.testing.expect(replacement.generation != object.generation);
    try std.testing.expect(replacement_watch.generation != watch.generation);
    try std.testing.expectError(error.StaleObject, loop.schedule(object, .{ .work = true }));
    try std.testing.expectError(error.StaleWatch, loop.borrowSocket(watch));
    loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true } } });
    loop.backend.push(.{ .detached = token });
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try loop.closeSocket(replacement_watch);
    _ = try loop.wait(0);
    try expectClosed(&loop, replacement, replacement_watch);
    try loop.releaseObject(replacement);
}

test "owner: scheduling coalesces and work scheduled during dispatch remains queued" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 2, 1);
    defer loop.deinit();
    const first = try loop.createObject();
    const second = try loop.createObject();
    try loop.schedule(first, .{ .work = true });
    try loop.schedule(first, .{ .io = true });
    try loop.schedule(second, .{ .work = true });
    const ready = loop.nextReady().?;
    try std.testing.expectEqual(first, ready.id);
    try std.testing.expect(ready.reasons.work and ready.reasons.io);
    try loop.schedule(first, .{ .work = true });
    try std.testing.expectEqual(second, loop.nextReady().?.id);
    try std.testing.expectEqual(first, loop.nextReady().?.id);
    try std.testing.expect(loop.nextReady() == null);
    try loop.releaseObject(first);
    try loop.releaseObject(second);
}

test "owner: native and poll readiness keeps multiple watch identities and closes exactly once" {
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        var loop = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 1, 2);
        defer loop.deinit();
        const object = try loop.createObject();
        var endpoint = try compat.wakeup.WakeupSocket.init();
        defer compat.socket.close(endpoint.send_sock);
        const first = try loop.adoptSocket(object, endpoint.recv_sock);
        const second = try loop.adoptSocket(object, try newSocket());
        try loop.setInterest(first, .{ .read = true });
        _ = loop.nextReady();
        endpoint.trigger();
        _ = try loop.wait(100);
        try std.testing.expectEqual(object, loop.nextReady().?.id);
        const event = (try loop.nextWatchEvent(object)).?;
        try std.testing.expectEqual(first, event.id);
        try std.testing.expect(event.result.ready.read);
        try endpoint.drain();
        try loop.closeSocket(first);
        try loop.closeSocket(second);
        var closed: usize = 0;
        for (0..8) |_| {
            _ = try loop.wait(100);
            while (try loop.nextWatchEvent(object)) |result| {
                try std.testing.expect(result.result == .closed);
                closed += 1;
            }
            if (closed == 2) break;
        }
        try std.testing.expectEqual(@as(usize, 2), closed);
        try loop.releaseObject(object);
    }
}

test "owner: deadline replacement cancellation and IO expiry coalesce" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const watch = try loop.adoptSocket(object, try newSocket());
    try loop.setInterest(watch, .{ .read = true });
    _ = loop.nextReady();
    try loop.setDeadline(object, 0);
    try loop.setDeadline(object, std.math.maxInt(u64));
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try loop.setDeadline(object, 0);
    try loop.setDeadline(object, null);
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try loop.setDeadline(object, 0);
    loop.backend.push(.{ .ready = .{ .token = loop.backend.token, .flags = .{ .read = true } } });
    _ = try loop.wait(0);
    const ready = loop.nextReady().?;
    try std.testing.expect(ready.reasons.io and ready.reasons.timer);
    try std.testing.expect((try loop.nextWatchEvent(object)).?.result.ready.read);
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try loop.closeSocket(watch);
    // Duplicate acknowledgements must not close twice or form a retirement-list cycle.
    loop.backend.push(.{ .detached = loop.backend.token });
    loop.backend.push(.{ .detached = loop.backend.token });
    _ = try loop.wait(0);
    try expectClosed(&loop, object, watch);
    try loop.setDeadline(object, compat.time.monotonicNs() + std.time.ns_per_s);
    try loop.releaseObject(object);
    const replacement = try loop.createObject();
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try loop.releaseObject(replacement);
}

test "owner: wait failure seals dispatch and admission without pretending retirement" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    try loop.schedule(object, .{ .work = true });
    loop.backend.fail_wait = true;
    try std.testing.expectError(error.InjectedWaitFailure, loop.wait(0));
    try std.testing.expectError(error.OwnerFaulted, loop.wait(0));
    try std.testing.expectError(error.OwnerFaulted, loop.createObject());
    try std.testing.expectError(error.OwnerFaulted, loop.schedule(object, .{ .work = true }));
    try std.testing.expectError(error.OwnerFaulted, loop.setDeadline(object, 0));
    try std.testing.expectError(error.OwnerFaulted, loop.nextWatchEvent(object));
    try std.testing.expect(loop.nextReady() == null);
    const fd = try newSocket();
    defer compat.socket.close(fd);
    try std.testing.expectError(error.OwnerFaulted, loop.adoptSocket(object, fd));
    try compat.socket.setNonBlocking(fd, true);
    // There are no watches to retire; removing this object does not fake a backend acknowledgement.
    try loop.releaseObject(object);
}

test "owner: partial interest failure revokes cached and late readiness until retirement" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const watch = try loop.adoptSocket(object, try newSocket());
    try loop.setInterest(watch, .{ .read = true });
    _ = loop.nextReady();
    const token = loop.backend.token;
    loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true } } });
    _ = try loop.wait(0);
    _ = loop.nextReady();
    // Readiness is pending, but changing the filter partially fails before dispatch.
    loop.backend.fail_modify = true;
    try std.testing.expectError(error.InjectedModificationFailure, loop.setInterest(watch, .{ .write = true }));
    try std.testing.expectError(error.SocketClosing, loop.borrowSocket(watch));
    try std.testing.expectError(error.SocketClosing, loop.setInterest(watch, .{ .read = true }));
    try std.testing.expect((try loop.nextWatchEvent(object)) == null);
    loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true, .write = true } } });
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try loop.closeSocket(watch);
    try std.testing.expectEqual(@as(usize, 1), loop.backend.remove_count);
    try std.testing.expect((try loop.nextWatchEvent(object)) == null);
    loop.backend.push(.{ .detached = token });
    _ = try loop.wait(0);
    try expectClosed(&loop, object, watch);
    try loop.releaseObject(object);
}

test "owner: terminal and failure latch independently until watch slot reuse" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    for (0..2) |_| {
        const watch = try loop.adoptSocket(object, try newSocket());
        try loop.setInterest(watch, .{ .read = true, .write = true });
        _ = loop.nextReady();
        const token = loop.backend.token;
        try std.testing.expect(loop.backend.interest.terminal);
        // Coalesce one batch and retain the observation after its notification is consumed.
        for (0..2) |_| loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .terminal = true } } });
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady().?.reasons.io);
        try std.testing.expect(loop.nextReady() == null);
        const first = (try loop.nextWatchEvent(object)).?.result.ready;
        try std.testing.expect(first.terminal and !first.failed);
        try std.testing.expect(!loop.backend.interest.terminal);
        try std.testing.expect(loop.backend.interest.read and loop.backend.interest.write);
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .terminal = true } } });
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady() == null);
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        // Failure after EOF is a new observation, rather than a duplicate terminal notification.
        loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .terminal = true, .failed = true } } });
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady().?.reasons.io);
        const failure = (try loop.nextWatchEvent(object)).?.result.ready;
        try std.testing.expect(!failure.terminal and failure.failed);
        loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .terminal = true, .failed = true } } });
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady() == null);
        // A terminal observation does not revoke the protocol's remaining data directions.
        loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true, .write = true, .terminal = true, .failed = true } } });
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady().?.reasons.io);
        const data = (try loop.nextWatchEvent(object)).?.result.ready;
        try std.testing.expect(data.read and data.write and !data.terminal and !data.failed);
        try loop.closeSocket(watch);
        loop.backend.push(.{ .detached = token });
        _ = try loop.wait(0);
        try expectClosed(&loop, object, watch);
        _ = loop.nextReady();
    }
    try loop.releaseObject(object);
}

test "owner: deadline replacement revokes queued expiry without losing other work" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 2, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const other = try loop.createObject();
    for ([_]?u64{ null, std.math.maxInt(u64), compat.time.monotonicNs() + 60 * std.time.ns_per_s }) |replacement| {
        try loop.setDeadline(object, 0);
        _ = try loop.wait(0);
        try loop.schedule(other, .{ .work = true });
        try loop.setDeadline(object, replacement);
        const ready = loop.nextReady().?;
        try std.testing.expectEqual(other, ready.id);
        try std.testing.expect(ready.reasons.work and !ready.reasons.timer);
        try std.testing.expect(loop.nextReady() == null);
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady() == null);
    }
    // Cancellation removes only the timer reason from an already coalesced dispatch.
    try loop.setDeadline(object, 0);
    _ = try loop.wait(0);
    try loop.schedule(object, .{ .work = true, .io = true, .closed = true });
    try loop.setDeadline(object, null);
    const ready = loop.nextReady().?;
    try std.testing.expectEqual(object, ready.id);
    try std.testing.expect(ready.reasons.work and ready.reasons.io and ready.reasons.closed and !ready.reasons.timer);
    // A newly due deadline must pass through wait again, not retain the previous expiry.
    try loop.setDeadline(object, 0);
    _ = try loop.wait(0);
    try loop.setDeadline(object, 0);
    try std.testing.expect(loop.nextReady() == null);
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady().?.reasons.timer);
    try std.testing.expect(loop.nextReady() == null);
    try loop.releaseObject(object);
    try loop.releaseObject(other);
}

test "owner: native and poll read backpressure preserves unread data and resumes without a fresh packet" {
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var loop = try owner.OwnerLoop(Backend, void).init(failing.allocator(), 1, 1);
        defer loop.deinit();
        const object = try loop.createObject();
        var endpoint = try compat.wakeup.WakeupSocket.init();
        defer compat.socket.close(endpoint.send_sock);
        const watch = try loop.adoptSocket(object, endpoint.recv_sock);
        try loop.setInterest(watch, .{ .read = true });
        try @import("../../support/platform/event_backend.zig").preparePollInput(&loop.backend);
        failing.fail_index = failing.alloc_index;
        _ = loop.nextReady();
        endpoint.trigger();
        _ = try loop.wait(100);
        try std.testing.expect(loop.nextReady().?.reasons.io);
        // Pause before consuming the cached watch event; the datagram remains unread.
        try loop.setInterest(watch, .{});
        _ = loop.nextReady();
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady() == null);
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        // Resumption schedules local work even if an edge backend has no new edge to report.
        try loop.setInterest(watch, .{ .read = true });
        try std.testing.expect(loop.nextReady().?.reasons.work);
        var byte: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try compat.net.recv(try loop.borrowSocket(watch), &byte, 0));
        try std.testing.expectEqual(@as(u8, 1), byte[0]);
        try std.testing.expectError(error.WouldBlock, compat.net.recv(try loop.borrowSocket(watch), &byte, 0));
        try loop.closeSocket(watch);
        var closed = false;
        for (0..8) |_| {
            _ = try loop.wait(100);
            if (try loop.nextWatchEvent(object)) |event| {
                try std.testing.expectEqual(watch, event.id);
                try std.testing.expect(event.result == .closed);
                closed = true;
                break;
            }
        }
        try std.testing.expect(closed);
        try loop.releaseObject(object);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "owner: native and poll terminal remains visible with unread TCP data while reads are paused" {
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
        var peer_open = true;
        defer if (peer_open) compat.socket.close(pair.peer);
        var local_owned = true;
        defer if (local_owned) compat.socket.close(pair.local);
        var loop = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 1, 1);
        defer loop.deinit();
        const object = try loop.createObject();
        const watch = try loop.adoptSocket(object, pair.local);
        local_owned = false;
        try loop.setInterest(watch, .{ .terminal = true });
        _ = loop.nextReady();
        const payload = "unread-before-fin";
        try std.testing.expectEqual(payload.len, try compat.net.send(pair.peer, payload, 0));
        compat.socket.close(pair.peer);
        peer_open = false;
        var terminal = false;
        for (0..8) |_| {
            _ = try loop.wait(100);
            while (loop.nextReady()) |_| {}
            while (try loop.nextWatchEvent(object)) |event| {
                try std.testing.expectEqual(watch, event.id);
                try std.testing.expect(event.result == .ready);
                try std.testing.expect(!event.result.ready.read and !event.result.ready.write and !event.result.ready.failed);
                terminal = terminal or event.result.ready.terminal;
            }
            if (terminal) break;
        }
        try std.testing.expect(terminal);
        // The kernel registration must be quiet too, not merely its public delivery latch.
        try @import("../../support/platform/event_backend.zig").expectDisabled(&loop.backend.native);
        // Repeated native HUP cannot create repeated protocol terminal work.
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady() == null);
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        try loop.setInterest(watch, .{ .read = true });
        try std.testing.expect(loop.nextReady().?.reasons.work);
        // Re-pausing after a direction change must not re-arm an already consumed terminal.
        try loop.setInterest(watch, .{});
        _ = loop.nextReady();
        try @import("../../support/platform/event_backend.zig").expectDisabled(&loop.backend.native);
        try loop.setDeadline(object, compat.time.monotonicNs());
        try loop.wake();
        try std.testing.expect(try loop.wait(100));
        try std.testing.expect(loop.nextReady().?.reasons.timer);
        try loop.setInterest(watch, .{ .read = true });
        _ = loop.nextReady();
        var received: [payload.len]u8 = undefined;
        var offset: usize = 0;
        while (offset < received.len) {
            const n = try compat.net.recv(try loop.borrowSocket(watch), received[offset..], 0);
            try std.testing.expect(n != 0);
            offset += n;
        }
        try std.testing.expectEqualStrings(payload, &received);
        var byte: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), try compat.net.recv(try loop.borrowSocket(watch), &byte, 0));
        try loop.closeSocket(watch);
        var closed = false;
        for (0..8) |_| {
            _ = try loop.wait(100);
            if (try loop.nextWatchEvent(object)) |event| {
                try std.testing.expect(event.result == .closed);
                closed = true;
                break;
            }
        }
        try std.testing.expect(closed);
        try loop.releaseObject(object);
    }
}

test "owner: interest changes revoke cached directions but retain unmaskable failure" {
    for ([_]bool{ false, true }) |terminal| {
        var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
        defer loop.deinit();
        const object = try loop.createObject();
        const watch = try loop.adoptSocket(object, try newSocket());
        try loop.setInterest(watch, .{ .read = true, .write = true });
        _ = loop.nextReady();
        const token = loop.backend.token;
        loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true, .write = true, .terminal = true, .failed = true } } });
        _ = try loop.wait(0);
        try loop.setInterest(watch, .{ .terminal = terminal });
        const ready = loop.nextReady().?;
        try std.testing.expect(!ready.reasons.work and ready.reasons.io);
        const flags = (try loop.nextWatchEvent(object)).?.result.ready;
        try std.testing.expect(!flags.read and !flags.write);
        try std.testing.expectEqual(terminal, flags.terminal);
        try std.testing.expect(flags.failed);
        try std.testing.expect((try loop.nextWatchEvent(object)) == null);
        try loop.closeSocket(watch);
        loop.backend.push(.{ .detached = token });
        _ = try loop.wait(0);
        try expectClosed(&loop, object, watch);
        try loop.releaseObject(object);
    }
}

fn initNativeOwner(allocator: std.mem.Allocator) !void {
    var loop = try owner.OwnerLoop(events.Backend, void).init(allocator, 2, 2);
    defer loop.deinit();
    const object = try loop.createObject();
    defer loop.releaseObject(object) catch unreachable;
    try loop.setDeadline(object, 0);
    try loop.wake();
    try std.testing.expect(try loop.wait(100));
    const ready = loop.nextReady() orelse return error.MissingTimer;
    try std.testing.expectEqual(object, ready.id);
    try std.testing.expect(ready.reasons.timer);
}

test "owner: initialization allocation failures release owner and native backend storage" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initNativeOwner, .{});
}

test "owner: retirement duplicates across batches do not free a closed slot twice" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const watch = try loop.adoptSocket(object, try newSocket());
    try loop.setInterest(watch, .{ .read = true });
    _ = loop.nextReady();
    const token = loop.backend.token;
    try loop.closeSocket(watch);
    loop.backend.push(.{ .detached = token });
    loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true } } });
    loop.backend.push(.{ .detached = token });
    // Capacity one yields a two-event native batch; the duplicate remains queued.
    _ = try loop.wait(0);
    const replacement_fd = try newSocket();
    var adopted = false;
    defer if (!adopted) compat.socket.close(replacement_fd);
    try std.testing.expectError(error.CapacityExceeded, loop.adoptSocket(object, replacement_fd));
    _ = try loop.wait(0);
    try compat.socket.setNonBlocking(replacement_fd, true);
    try std.testing.expectEqual(@as(usize, 1), loop.backend.remove_count);
    try std.testing.expect(loop.nextReady().?.reasons.closed);
    try std.testing.expect(loop.nextReady() == null);
    try expectClosed(&loop, object, watch);
    const replacement = try loop.adoptSocket(object, replacement_fd);
    adopted = true;
    try std.testing.expectEqual(watch.slot, replacement.slot);
    try std.testing.expect(watch.generation != replacement.generation);
    try loop.setInterest(replacement, .{ .read = true });
    _ = loop.nextReady();
    loop.backend.push(.{ .detached = token });
    _ = try loop.wait(0);
    try std.testing.expect(loop.nextReady() == null);
    try std.testing.expectEqual(replacement_fd, try loop.borrowSocket(replacement));
    try loop.closeSocket(replacement);
    loop.backend.push(.{ .detached = loop.backend.token });
    _ = try loop.wait(0);
    try expectClosed(&loop, object, replacement);
    try loop.releaseObject(object);
}

fn expectFaultRetainsWatch(loop: anytype, object: owner.ObjectId, watch: owner.WatchId, fd: compat.socket.socket_t) !void {
    try std.testing.expect(loop.nextReady() == null);
    try std.testing.expectError(error.OwnerFaulted, loop.borrowSocket(watch));
    try std.testing.expectError(error.OwnerFaulted, loop.setInterest(watch, .{ .write = true }));
    try std.testing.expectError(error.OwnerFaulted, loop.closeSocket(watch));
    try std.testing.expectError(error.OwnerFaulted, loop.wait(0));
    try std.testing.expectError(error.OwnerFaulted, loop.nextWatchEvent(object));
    try std.testing.expectError(error.OwnerFaulted, loop.createObject());
    try std.testing.expectError(error.ObjectHasWatches, loop.releaseObject(object));
    // The fd must remain alive for kernel references; only process exit reclaims it.
    try compat.socket.setNonBlocking(fd, true);
}

test "owner: removal wait and unexpected retirement failures retain sockets until process exit" {
    const Failure = enum { removal, wait, unsolicited_retirement };
    const Run = struct {
        fn execute(failure: Failure) !void {
            var metrics: wizdns.runtime.wait_metrics.WaitMetrics = .{};
            var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
            loop.attachWaitMetrics(&metrics);
            const object = try loop.createObject();
            const fd = try newSocket();
            const watch = try loop.adoptSocket(object, fd);
            try loop.setInterest(watch, .{ .read = true });
            switch (failure) {
                .removal => {
                    loop.backend.fail_remove = true;
                    try std.testing.expectError(error.InjectedRemovalFailure, loop.closeSocket(watch));
                },
                .wait => {
                    loop.backend.fail_wait = true;
                    try std.testing.expectError(error.InjectedWaitFailure, loop.wait(0));
                },
                .unsolicited_retirement => {
                    loop.backend.push(.{ .detached = loop.backend.token });
                    try std.testing.expectError(error.UnexpectedRetirement, loop.wait(0));
                },
            }
            try expectFaultRetainsWatch(&loop, object, watch, fd);
            const snapshot = metrics.snapshot();
            try std.testing.expectEqual(@as(u64, 1), snapshot.watches);
            try std.testing.expectEqual(@as(u64, 1), snapshot.ready_objects);
            try std.testing.expectEqual(@as(u64, @intFromBool(failure == .removal)), snapshot.retiring_watches);
            try std.testing.expectEqual(@as(usize, @intFromBool(failure == .removal)), loop.backend.remove_count);
            compat.process.terminateFailure();
        }
    };
    for (std.enums.values(Failure)) |failure| {
        try death.expectFailure(@src().fn_name, @tagName(failure), 5000, failure, Run.execute);
    }
}

test "owner: exhausted object and watch generations never wrap into reusable identities" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    loop.objects[0].generation = std.math.maxInt(u32);
    loop.watches[0].generation = std.math.maxInt(u32);
    const object = try loop.createObject();
    const watch = try loop.adoptSocket(object, try newSocket());
    try std.testing.expectEqual(std.math.maxInt(u32), object.generation);
    try std.testing.expectEqual(std.math.maxInt(u32), watch.generation);
    try loop.closeSocket(watch);
    _ = try loop.wait(0);
    try expectClosed(&loop, object, watch);
    const extra = try newSocket();
    defer compat.socket.close(extra);
    try std.testing.expectError(error.CapacityExceeded, loop.adoptSocket(object, extra));
    try compat.socket.setNonBlocking(extra, true);
    try std.testing.expectError(error.StaleWatch, loop.borrowSocket(watch));
    try loop.releaseObject(object);
    try std.testing.expectError(error.CapacityExceeded, loop.createObject());
    try std.testing.expectError(error.StaleObject, loop.schedule(object, .{ .work = true }));
    try std.testing.expect(loop.nextReady() == null);
}

test "owner: full native and poll capacity retires registered and adopted watches without allocation" {
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        for ([_]bool{ false, true }) |all_registered| {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
            var loop = try owner.OwnerLoop(Backend, void).init(failing.allocator(), 4, 8);
            defer loop.deinit();
            failing.fail_index = failing.alloc_index;
            failing.resize_fail_index = failing.resize_index;
            var objects: [4]owner.ObjectId = undefined;
            var watches: [8]owner.WatchId = undefined;
            for (&objects, 0..) |*object, i| {
                object.* = try loop.createObject();
                try loop.setDeadline(object.*, 0);
                for (0..2) |j| {
                    const watch = try loop.adoptSocket(object.*, try newSocket());
                    watches[i * 2 + j] = watch;
                    if (all_registered or j == 0) try loop.setInterest(watch, .{ .read = true });
                }
            }
            const extra = try newSocket();
            defer compat.socket.close(extra);
            try std.testing.expectError(error.CapacityExceeded, loop.createObject());
            for (watches) |watch| {
                try loop.closeSocket(watch);
                try loop.closeSocket(watch);
                try std.testing.expectError(error.SocketClosing, loop.borrowSocket(watch));
            }
            try std.testing.expectError(error.CapacityExceeded, loop.adoptSocket(objects[0], extra));
            var closed: [8]bool = @splat(false);
            var timed: [4]bool = @splat(false);
            var count: usize = 0;
            for (0..32) |_| {
                _ = try loop.wait(100);
                while (loop.nextReady()) |ready| {
                    try std.testing.expectEqual(objects[ready.id.slot], ready.id);
                    timed[ready.id.slot] = timed[ready.id.slot] or ready.reasons.timer;
                    while (try loop.nextWatchEvent(ready.id)) |event| {
                        try std.testing.expect(event.result == .closed);
                        try std.testing.expectEqual(watches[event.id.slot], event.id);
                        try std.testing.expectEqual(ready.id.slot, event.id.slot / 2);
                        try std.testing.expect(!closed[event.id.slot]);
                        closed[event.id.slot] = true;
                        count += 1;
                    }
                }
                if (count == watches.len) break;
            }
            try std.testing.expectEqual(watches.len, count);
            for (objects, timed) |object, expired| {
                try std.testing.expect(expired);
                try loop.releaseObject(object);
            }
            try std.testing.expect(loop.nextReady() == null);
            try std.testing.expect(!failing.has_induced_failure);
        }
    }
}

test "owner: watch FIFO coalesces and a hot watch cannot overtake queued peers" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 3);
    defer loop.deinit();
    const object = try loop.createObject();
    var watches: [3]owner.WatchId = undefined;
    var tokens: [3]u64 = undefined;
    for (&watches, &tokens) |*watch, *token| {
        watch.* = try loop.adoptSocket(object, try newSocket());
        try loop.setInterest(watch.*, .{ .read = true, .write = true });
        token.* = loop.backend.token;
    }
    for (tokens) |token| loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true } } });
    loop.backend.push(.{ .ready = .{ .token = tokens[0], .flags = .{ .write = true } } });
    _ = try loop.wait(0);
    const first = (try loop.nextWatchEvent(object)).?;
    try std.testing.expectEqual(watches[0], first.id);
    try std.testing.expect(first.result.ready.read and first.result.ready.write);
    // New work on the consumed watch goes behind peers already awaiting dispatch.
    loop.backend.push(.{ .ready = .{ .token = tokens[0], .flags = .{ .read = true } } });
    _ = try loop.wait(0);
    for ([_]usize{ 1, 2, 0 }) |index| {
        const event = (try loop.nextWatchEvent(object)).?;
        try std.testing.expectEqual(watches[index], event.id);
        try std.testing.expect(event.result.ready.read);
        try std.testing.expect(!event.result.ready.write);
    }
    try std.testing.expect((try loop.nextWatchEvent(object)) == null);
    for (watches, tokens) |watch, token| {
        try loop.closeSocket(watch);
        loop.backend.push(.{ .detached = token });
    }
    _ = try loop.wait(0);
    var closed: usize = 0;
    while (try loop.nextWatchEvent(object)) |event| {
        try std.testing.expect(event.result == .closed);
        closed += 1;
    }
    try std.testing.expectEqual(watches.len, closed);
    try loop.releaseObject(object);
}

test "owner: queued watch revocation closure and slot reuse leave no stale FIFO links" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 2);
    defer loop.deinit();
    const object = try loop.createObject();
    const first = try loop.adoptSocket(object, try newSocket());
    try loop.setInterest(first, .{ .read = true });
    const first_token = loop.backend.token;
    const second = try loop.adoptSocket(object, try newSocket());
    try loop.setInterest(second, .{ .read = true });
    const second_token = loop.backend.token;
    loop.backend.push(.{ .ready = .{ .token = first_token, .flags = .{ .read = true } } });
    loop.backend.push(.{ .ready = .{ .token = second_token, .flags = .{ .read = true } } });
    _ = try loop.wait(0);
    try loop.setInterest(first, .{});
    try loop.closeSocket(second);
    loop.backend.push(.{ .detached = second_token });
    _ = try loop.wait(0);
    // Revoked head is skipped; queued readiness for the second becomes one closed event.
    try expectClosed(&loop, object, second);
    const replacement = try loop.adoptSocket(object, try newSocket());
    try std.testing.expectEqual(second.slot, replacement.slot);
    try std.testing.expect(replacement.generation != second.generation);
    try loop.setInterest(replacement, .{ .read = true });
    const replacement_token = loop.backend.token;
    loop.backend.push(.{ .ready = .{ .token = second_token, .flags = .{ .read = true } } });
    loop.backend.push(.{ .ready = .{ .token = replacement_token, .flags = .{ .read = true } } });
    _ = try loop.wait(0);
    try std.testing.expectEqual(replacement, (try loop.nextWatchEvent(object)).?.id);
    try std.testing.expect((try loop.nextWatchEvent(object)) == null);
    for ([_]owner.WatchId{ first, replacement }, [_]u64{ first_token, replacement_token }) |watch, token| {
        try loop.closeSocket(watch);
        loop.backend.push(.{ .detached = token });
    }
    _ = try loop.wait(0);
    var closed: usize = 0;
    while (try loop.nextWatchEvent(object)) |event| {
        try std.testing.expect(event.result == .closed);
        closed += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), closed);
    try loop.releaseObject(object);
}

test "owner: socket handoff waits for retirement and transfers only on consumption" {
    var source = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer source.deinit();
    var destination = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer destination.deinit();
    const object = try source.createObject();
    const target = try destination.createObject();
    const fd = try newSocket();
    const watch = try source.adoptSocket(object, fd);
    try source.setInterest(watch, .{ .read = true });
    _ = source.nextReady();
    const token = source.backend.token;
    try source.detachSocket(watch);
    try source.detachSocket(watch);
    try std.testing.expectEqual(@as(usize, 1), source.backend.remove_count);
    try std.testing.expectError(error.SocketClosing, source.borrowSocket(watch));
    try std.testing.expectError(error.SocketClosing, source.setInterest(watch, .{ .write = true }));
    try std.testing.expectError(error.ObjectHasWatches, source.releaseObject(object));
    source.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true } } });
    _ = try source.wait(0);
    try std.testing.expect((try source.nextWatchEvent(object)) == null);
    try compat.socket.setNonBlocking(fd, true);
    source.backend.push(.{ .detached = token });
    _ = try source.wait(0);
    try source.detachSocket(watch);
    try std.testing.expectError(error.DuplicateSocket, source.adoptSocket(object, fd));
    try compat.socket.setNonBlocking(fd, true);
    try std.testing.expect(source.nextReady().?.reasons.closed);
    const event = (try source.nextWatchEvent(object)).?;
    try std.testing.expectEqual(fd, event.result.detached);
    try std.testing.expectError(error.StaleWatch, source.borrowSocket(watch));
    try source.releaseObject(object);
    const transferred = try destination.adoptSocket(target, event.result.detached);
    try std.testing.expectEqual(fd, try destination.borrowSocket(transferred));
    source.backend.push(.{ .detached = token });
    source.backend.push(.{ .ready = .{ .token = token, .flags = .{ .write = true } } });
    _ = try source.wait(0);
    try std.testing.expect(source.nextReady() == null);
    try compat.socket.setNonBlocking(fd, true);
    try destination.closeSocket(transferred);
    _ = try destination.wait(0);
    try expectClosed(&destination, target, transferred);
    try destination.releaseObject(target);
}

test "owner: close cancels handoff before and after retirement without a second removal" {
    for ([_]bool{ false, true }) |registered| {
        for ([_]bool{ false, true }) |acknowledged| {
            var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
            defer loop.deinit();
            const object = try loop.createObject();
            const fd = try newSocket();
            const watch = try loop.adoptSocket(object, fd);
            if (registered) try loop.setInterest(watch, .{ .read = true });
            _ = loop.nextReady();
            try loop.detachSocket(watch);
            if (acknowledged) {
                if (registered) loop.backend.push(.{ .detached = loop.backend.token });
                _ = try loop.wait(0);
                _ = loop.nextReady();
            }
            try compat.socket.setNonBlocking(fd, true);
            try loop.closeSocket(watch);
            try loop.closeSocket(watch);
            try std.testing.expectError(error.SocketClosing, loop.detachSocket(watch));
            if (!acknowledged) {
                try compat.socket.setNonBlocking(fd, true);
                if (registered) loop.backend.push(.{ .detached = loop.backend.token });
                _ = try loop.wait(0);
            }
            try std.testing.expectEqual(@as(usize, if (registered) 1 else 0), loop.backend.remove_count);
            try expectClosed(&loop, object, watch);
            try loop.releaseObject(object);
        }
    }
}

test "owner: unregistered and failed-registration handoffs release capacity and can be readopted" {
    for ([_]bool{ false, true }) |failed_registration| {
        var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
        defer loop.deinit();
        const object = try loop.createObject();
        const fd = try newSocket();
        const watch = try loop.adoptSocket(object, fd);
        if (failed_registration) {
            loop.backend.fail_register = true;
            try std.testing.expectError(error.InjectedRegistrationFailure, loop.setInterest(watch, .{ .read = true }));
        }
        try loop.detachSocket(watch);
        if (failed_registration) loop.backend.push(.{ .detached = loop.backend.token });
        _ = try loop.wait(0);
        const event = (try loop.nextWatchEvent(object)).?;
        try std.testing.expectEqual(fd, event.result.detached);
        try std.testing.expectEqual(@as(usize, 0), loop.watch_count);
        const replacement = try loop.adoptSocket(object, event.result.detached);
        try std.testing.expect(replacement.generation != watch.generation);
        try compat.socket.setNonBlocking(try loop.borrowSocket(replacement), true);
        try loop.closeSocket(replacement);
        _ = try loop.wait(0);
        try expectClosed(&loop, object, replacement);
        try loop.releaseObject(object);
    }
}

test "owner: native and poll handoff preserves unread data for the destination backend" {
    inline for (.{ events.Backend, PollBackend }) |Backend| {
        inline for (.{ events.Backend, PollBackend }) |Destination| {
            var source = try owner.OwnerLoop(Backend, void).init(std.testing.allocator, 1, 1);
            defer source.deinit();
            var destination = try owner.OwnerLoop(Destination, void).init(std.testing.allocator, 1, 1);
            defer destination.deinit();
            const object = try source.createObject();
            const target = try destination.createObject();
            var endpoint = try compat.wakeup.WakeupSocket.init();
            defer compat.socket.close(endpoint.send_sock);
            const watch = try source.adoptSocket(object, endpoint.recv_sock);
            try source.setInterest(watch, .{ .read = true });
            endpoint.trigger();
            try source.detachSocket(watch);
            var handed_off: ?compat.socket.socket_t = null;
            for (0..8) |_| {
                _ = try source.wait(100);
                while (try source.nextWatchEvent(object)) |event| {
                    try std.testing.expect(event.result == .detached);
                    handed_off = event.result.detached;
                }
                if (handed_off != null) break;
            }
            try std.testing.expect(handed_off != null);
            try source.releaseObject(object);
            const transferred = try destination.adoptSocket(target, handed_off.?);
            try destination.setInterest(transferred, .{ .read = true });
            _ = destination.nextReady();
            var readable = false;
            for (0..8) |_| {
                _ = try destination.wait(100);
                while (try destination.nextWatchEvent(target)) |event| {
                    try std.testing.expect(event.result == .ready);
                    readable = readable or event.result.ready.read;
                }
                if (readable) break;
            }
            try std.testing.expect(readable);
            try endpoint.drain();
            try destination.closeSocket(transferred);
            var closed = false;
            for (0..8) |_| {
                _ = try destination.wait(100);
                while (try destination.nextWatchEvent(target)) |event| {
                    try std.testing.expect(event.result == .closed);
                    closed = true;
                }
                if (closed) break;
            }
            try std.testing.expect(closed);
            try destination.releaseObject(target);
        }
    }
}

test "owner: terminal subscription update failure isolates watch without faulting owner" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const fd = try newSocket();
    const watch = try loop.adoptSocket(object, fd);
    try loop.setInterest(watch, .{});
    _ = loop.nextReady();
    loop.backend.fail_modify = true;
    loop.backend.push(.{ .ready = .{ .token = loop.backend.token, .flags = .{ .terminal = true } } });
    _ = try loop.wait(0);
    try std.testing.expect(!loop.faulted);
    const ready = loop.nextReady() orelse return error.TestExpectedReady;
    try std.testing.expectEqual(object, ready.id);
    try std.testing.expect(ready.reasons.io);
    const ev = (try loop.nextWatchEvent(object)) orelse return error.TestExpectedWatchEvent;
    try std.testing.expectEqual(watch, ev.id);
    try std.testing.expect(ev.result.ready.failed);
    try std.testing.expectError(error.SocketClosing, loop.setInterest(watch, .{ .read = true }));
    try compat.socket.setNonBlocking(fd, true);
    try std.testing.expectEqual(@as(usize, 1), loop.watch_count);
    try std.testing.expectEqual(@as(usize, 0), loop.backend.remove_count);
    loop.backend.fail_modify = false;
    try loop.closeSocket(watch);
    loop.backend.push(.{ .detached = loop.backend.token });
    _ = try loop.wait(0);
    try expectClosed(&loop, object, watch);
    try loop.releaseObject(object);
}

test "owner: disabling write does not synthesize read work but resumption does" {
    var loop = try owner.OwnerLoop(DelayedBackend, void).init(std.testing.allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    const watch = try loop.adoptSocket(object, try newSocket());
    try loop.setInterest(watch, .{ .read = true, .write = true });
    try std.testing.expect(loop.nextReady().?.reasons.work);
    try loop.setInterest(watch, .{ .read = true });
    try std.testing.expect(loop.nextReady() == null);
    const token = loop.backend.token;
    loop.backend.push(.{ .ready = .{ .token = token, .flags = .{ .read = true } } });
    _ = try loop.wait(0);
    const ready = loop.nextReady().?;
    try std.testing.expect(ready.reasons.io and !ready.reasons.work);
    try std.testing.expect((try loop.nextWatchEvent(object)).?.result.ready.read);
    try loop.setInterest(watch, .{});
    try std.testing.expect(loop.nextReady() == null);
    try loop.setInterest(watch, .{ .read = true });
    try std.testing.expect(loop.nextReady().?.reasons.work);
    try loop.closeSocket(watch);
    loop.backend.push(.{ .detached = token });
    _ = try loop.wait(0);
    try expectClosed(&loop, object, watch);
    try loop.releaseObject(object);
}

test "owner: shared Watch remains leased through delayed failed-registration retirement and terminal consumption" {
    const Loop = owner.OwnerLoop(DelayedBackend, void);
    var storage = try Loop.Storage.init(std.testing.allocator, 2, 1);
    defer storage.deinit();
    var first = try Loop.initShared(std.testing.allocator, &storage);
    defer first.deinit();
    var second = try Loop.initShared(std.testing.allocator, &storage);
    defer second.deinit();
    const source = try first.createObject();
    defer first.releaseObject(source) catch unreachable;
    const target = try second.createObject();
    defer second.releaseObject(target) catch unreachable;
    const fd = try newSocket();
    const old = try first.adoptSocket(source, fd);
    first.backend.fail_register = true;
    try std.testing.expectError(error.InjectedRegistrationFailure, first.setInterest(old, .{ .read = true }));
    try first.closeSocket(old);
    _ = try first.wait(0);
    try std.testing.expectEqual(1, storage.watches_used);
    const extra = try newSocket();
    var transferred = false;
    defer if (!transferred) compat.socket.close(extra);
    try std.testing.expectError(error.CapacityExceeded, second.adoptSocket(target, extra));
    first.backend.push(.{ .detached = first.backend.token });
    _ = try first.wait(0);
    try std.testing.expectEqual(1, storage.watches_used);
    try std.testing.expectError(error.CapacityExceeded, second.adoptSocket(target, extra));
    try expectClosed(&first, source, old);
    while (first.nextReady()) |_| {}
    const replacement = try second.adoptSocket(target, extra);
    transferred = true;
    try std.testing.expectEqual(old.slot, replacement.slot);
    try std.testing.expect(old.generation != replacement.generation);
    try std.testing.expectError(error.StaleWatch, first.borrowSocket(replacement));
    try second.closeSocket(replacement);
    _ = try second.wait(0);
    try expectClosed(&second, target, replacement);
    while (second.nextReady()) |_| {}
    try std.testing.expectEqual(0, storage.watches_used);
}
