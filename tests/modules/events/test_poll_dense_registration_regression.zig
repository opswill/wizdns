// Dense poll registrations repair stable caller states and map suspended inputs without key snapshots.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Native = wizdns.internals.platform.events_poll.Native;

test "dense poll: sparse keys and more than 255 rows survive arbitrary removal without allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var native = try Native.init(failing.allocator(), 8192);
    defer native.deinit(failing.allocator());
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var states: [257]usize = @splat(0);
    // Opaque descriptors exercise metadata only; no poll syscall uses these values.
    for (&states, 0..) |*state, i| try native.update(@intCast(i + 1024), i * 31 + 1, .{ .read = true }, state);
    try std.testing.expect(states[256] > 255);
    for ([_]usize{ 0, 128, 256 }) |i| {
        try std.testing.expect(try native.remove(@intCast(i + 1024), i * 31 + 1, &states[i]));
        try std.testing.expectEqual(0, states[i]);
        for (&states, 0..) |*state, j| {
            if (state.* != 0) try native.update(@intCast(j + 1024), j * 31 + 1, .{ .write = true }, state);
        }
        try native.update(@intCast(i + 1024), i * 31 + 1, .{ .read = true }, &states[i]);
    }
    var copied = states[1];
    try std.testing.expectError(error.InvalidEventRegistration, native.update(1025, 32, .{ .read = true }, &copied));
    try std.testing.expectError(error.InvalidEventRegistration, native.remove(1025, 32, &copied));
    for (&states, 0..) |*state, i| {
        try std.testing.expect(try native.remove(@intCast(i + 1024), i * 31 + 1, state));
        try std.testing.expectEqual(0, state.*);
    }
    try std.testing.expectEqual(1, native.len);
    try std.testing.expect(!failing.has_induced_failure);
}

test "dense poll: rotating small batches skip suspended rows and preserve unread data through compaction" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var native = try Native.init(failing.allocator(), 257);
    defer native.deinit(failing.allocator());
    var endpoints: [17]compat.wakeup.WakeupSocket = undefined;
    var initialized: usize = 0;
    defer for (endpoints[0..initialized]) |*endpoint| endpoint.deinit();
    for (&endpoints) |*endpoint| {
        endpoint.* = try compat.wakeup.WakeupSocket.init();
        initialized += 1;
    }
    var states: [17]usize = @splat(0);
    for (&endpoints, &states, 0..) |*endpoint, *state, i| {
        try native.update(endpoint.recv_sock, i * 13 + 1, .{ .read = true }, state);
        if (i % 3 == 0) try native.update(endpoint.recv_sock, i * 13 + 1, .{ .terminal = false }, state);
        endpoint.trigger();
    }
    try native.wake();
    try native.prepareInput();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var seen: [17]bool = @splat(false);
    var remaining: usize = 11;
    var woke = false;
    var output: [2]compat.events.NativeEvent = undefined;
    const deadline = compat.time.monotonicNs() + 2 * std.time.ns_per_s;
    while (remaining != 0 or !woke) {
        if (compat.time.monotonicNs() >= deadline) return error.Timeout;
        const count = try native.wait(&output, 100);
        for (output[0..count]) |event| {
            if (event.key == 0) {
                try std.testing.expect(!woke);
                woke = true;
                continue;
            }
            const i = (event.key - 1) / 13;
            try std.testing.expect(i < endpoints.len and event.key == i * 13 + 1);
            try std.testing.expect(i % 3 != 0 and !seen[i] and event.flags.read);
            seen[i] = true;
            remaining -= 1;
            try endpoints[i].drain();
        }
    }
    for (&endpoints, &states, 0..) |*endpoint, *state, i| {
        if (i % 3 == 0) try native.update(endpoint.recv_sock, i * 13 + 1, .{ .read = true }, state);
    }
    try std.testing.expect(!failing.has_induced_failure);
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    remaining = 6;
    while (remaining != 0) {
        if (compat.time.monotonicNs() >= deadline) return error.Timeout;
        const count = try native.wait(output[0..1], 100);
        for (output[0..count]) |event| {
            try std.testing.expect(event.key != 0);
            const i = (event.key - 1) / 13;
            try std.testing.expect(i < endpoints.len and event.key == i * 13 + 1);
            try std.testing.expect(i % 3 == 0 and !seen[i] and event.flags.read);
            seen[i] = true;
            remaining -= 1;
            try endpoints[i].drain();
            try std.testing.expect(try native.remove(endpoints[i].recv_sock, event.key, &states[i]));
        }
    }
    for (&endpoints, &states, 0..) |*endpoint, *state, i| {
        try std.testing.expect(seen[i]);
        try std.testing.expect(try native.remove(endpoint.recv_sock, i * 13 + 1, state));
        try std.testing.expectEqual(0, state.*);
    }
    try std.testing.expectEqual(0, try native.wait(&output, 0));
    try std.testing.expectEqual(1, native.len);
    try std.testing.expect(!failing.has_induced_failure);
}
