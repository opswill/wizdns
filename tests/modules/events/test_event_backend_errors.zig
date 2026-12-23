// Verify native wait failures and allocation-free delivery without dropping notifications.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const skip = @import("../../support/core/skip.zig");

test "event backend: invalid epoll descriptor preserves a wait failure" {
    var backend_state = try backend_fixture.initBackend(compat.events.Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try @import("../../support/platform/event_backend.zig").expectWaitFailure(backend);
}

test "event backend: stable delivery allocates only during input preparation" {
    inline for (.{ compat.events.Backend, compat.events.EventBackend(wizdns.internals.platform.events_poll.Native) }) |Backend| {
        var endpoint = try compat.wakeup.WakeupSocket.init();
        defer endpoint.deinit();
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var backend_state = try backend_fixture.initBackend(Backend, failing.allocator(), 1);
        defer backend_state.deinit();
        const backend = &backend_state.backend;
        try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = 7 }, .{ .read = true });
        try backend_fixture.preparePollInput(backend);
        failing.fail_index = failing.alloc_index;
        var output: [2]compat.events.Event = undefined;
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
        endpoint.trigger();
        // Reject insufficient delivery storage before consuming readiness.
        try std.testing.expectError(error.EmptyEventBuffer, backend.wait(&.{}, 0));
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expectEqual(@as(u64, 7), output[0].ready.token);
        try std.testing.expect(output[0].ready.flags.read);
        try endpoint.drain();
        try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = 7 }, .{ .terminal = true });
        try backend.unregister(endpoint.recv_sock, .{ .slot = 0, .token = 7 });
        var detached = false;
        for (0..8) |_| {
            const count = try backend.wait(&output, 100);
            for (output[0..count]) |event| if (event == .detached) {
                try std.testing.expectEqual(@as(u64, 7), event.detached);
                detached = true;
            };
            if (detached) break;
        }
        try std.testing.expect(detached);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "event backend: native wait bounds delivery to reserved storage without losing readiness" {
    const Preferred = @FieldType(@FieldType(@FieldType(compat.events.Backend, "native"), "implementation"), "preferred");
    if (Preferred == wizdns.internals.platform.events_poll.Native) {
        return skip.withReason("reserved native event storage requires a backend other than poll");
    }
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var native = Preferred.init(std.testing.allocator, 1) catch |err| {
        if (err == error.UnsupportedEventBackend) {
            return skip.withReason("the operating system does not provide the preferred native event backend");
        }
        return err;
    };
    defer native.deinit(std.testing.allocator);
    var state: usize = 0;
    try native.update(endpoint.recv_sock, 1, .{ .read = true }, &state);
    endpoint.trigger();
    try compat.net.waitReadable(endpoint.recv_sock, 1000);
    try native.wake();
    var output: [4]compat.events.NativeEvent = undefined;
    try std.testing.expectError(error.EmptyEventBuffer, native.wait(&.{}, 0));
    var saw_read = false;
    var saw_wake = false;
    const deadline = compat.time.monotonicNs() + std.time.ns_per_s;
    while (!saw_read or !saw_wake) {
        if (compat.time.monotonicNs() >= deadline) return error.Timeout;
        const count = try native.wait(&output, 100);
        try std.testing.expect(count <= 1);
        for (output[0..count]) |event| switch (event.key) {
            0 => saw_wake = true,
            1 => {
                try std.testing.expect(event.flags.read);
                saw_read = true;
                try endpoint.drain();
            },
            else => return error.UnexpectedReadiness,
        };
    }
    if (!try native.remove(endpoint.recv_sock, 1, &state)) {
        while (true) {
            if (compat.time.monotonicNs() >= deadline) return error.Timeout;
            const count = try native.wait(&output, 100);
            try std.testing.expect(count <= 1);
            if (count != 0 and output[0].detached) {
                try std.testing.expectEqual(@as(usize, 1), output[0].key);
                break;
            }
        }
    }
}

test "event backend: kqueue retains successful filter changes across partial failure" {
    const K = struct {
        pub const Kevent = struct { ident: usize = 1, filter: i16, flags: u16, data: isize = 0 };
        pub const EV = struct {
            pub const DELETE = 1;
            pub const ERROR = 2;
            pub const CLEAR = 4;
        };
        pub const EVFILT = struct {
            pub const READ = -1;
            pub const WRITE = -2;
        };
    };
    const apply = wizdns.internals.platform.events_kqueue.Native.applyReceipts;
    const changes = [_]K.Kevent{ .{ .filter = K.EVFILT.READ, .flags = 0 }, .{ .filter = K.EVFILT.WRITE, .flags = 0 } };
    var receipts = changes;
    for (&receipts) |*receipt| receipt.flags = K.EV.ERROR;
    var both: usize = 0;
    try apply(K, &changes, &receipts, &both);
    for (0..2) |bad| {
        var partial: usize = 0;
        receipts[bad].data = 1;
        try std.testing.expectError(error.EventRegistrationFailed, apply(K, &changes, &receipts, &partial));
        try std.testing.expect(partial != 0 and partial != both);
        var remaining = both;
        var deletes = changes;
        for (&deletes) |*event| event.flags = K.EV.DELETE;
        try std.testing.expectError(error.EventRegistrationFailed, apply(K, &deletes, &receipts, &remaining));
        try std.testing.expectEqual(both, remaining | partial);
        try std.testing.expectEqual(0, remaining & partial);
        receipts[bad].data = 0;
    }
}
