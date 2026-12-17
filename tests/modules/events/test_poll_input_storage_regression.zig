// Persistent poll inputs partition enabled and paused registrations while preserving caller identities.
const std = @import("std");
const compat_atomic = @import("wizdns").platform.compat.atomic;
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const Native = wizdns.internals.platform.events_poll.Native;
const TcpPair = @import("../../support/core/tcp_pair.zig").TcpPair;

fn expectPartition(native: *Native) !void {
    try std.testing.expect(native.enabled_len >= 1 and native.enabled_len <= native.len);
    if (native.len == 1) {
        try std.testing.expectEqual(0, native.inputs.len);
        return;
    }
    try std.testing.expectEqual(native.len, native.inputs.len);
    try std.testing.expectEqual(0, native.records[0]);
    try std.testing.expectEqual(native.wakeup.recv_sock, native.fds[0].fd);
    for (native.records[1..], native.fds[1..], 1..) |key, pfd, index| {
        const record = native.storage.rows[key - 1];
        try std.testing.expectEqual(index < native.enabled_len, record.interest.read or record.interest.write or record.interest.terminal);
        try std.testing.expectEqual(record.interest.read, pfd.events & compat.poll.POLL.IN != 0);
        try std.testing.expectEqual(record.interest.write, pfd.events & compat.poll.POLL.OUT != 0);
        try std.testing.expectEqual(index + 1, record.state.?.*);
        try std.testing.expectEqual(@as(compat.socket.socket_t, @intCast(key + 1024)), pfd.fd);
    }
}

test "poll input: enabled partition and stable caller positions survive pause resume removal and reuse" {
    const count = 257;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var native = try Native.init(failing.allocator(), count + 1);
    defer native.deinit(failing.allocator());
    var states: [count]usize = @splat(0);
    // Metadata-only descriptors must never be passed to native.wait or any socket syscall.
    for (&states, 0..) |*state, index| try native.update(@intCast(index + 1025), index + 1, .{ .terminal = false }, state);
    try native.prepareInput();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try std.testing.expectEqual(count + 1, native.len);
    try std.testing.expectEqual(1, native.enabled_len);
    try expectPartition(&native);
    for (0..8) |round| {
        for (0..count) |step| {
            const index = (step * 17) % count;
            const interest: compat.events.Interest = switch ((index + round) % 4) {
                0 => .{ .read = true },
                1 => .{ .write = true },
                2 => .{ .terminal = true },
                else => .{ .terminal = false },
            };
            try native.update(@intCast(index + 1025), index + 1, interest, &states[index]);
            try expectPartition(&native);
        }
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        for ([_]usize{ 0, 128, 256 }) |index| {
            try std.testing.expect(try native.remove(@intCast(index + 1025), index + 1, &states[index]));
            try std.testing.expectEqual(0, states[index]);
            try native.prepareInput();
            try expectPartition(&native);
            try native.update(@intCast(index + 1025), index + 1, .{ .terminal = false }, &states[index]);
            try native.prepareInput();
            try expectPartition(&native);
        }
    }
    for (&states, 0..) |*state, index| try std.testing.expect(try native.remove(@intCast(index + 1025), index + 1, state));
    try std.testing.expectEqual(1, native.len);
    try std.testing.expectEqual(1, native.enabled_len);
    try expectPartition(&native);
    try std.testing.expect(!failing.has_induced_failure);
}

test "poll input: exact snapshots allocate only for actual registrations across capacity sizes" {
    for ([_]usize{ 1, 63, 64, 257, 4096 }) |capacity| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var native = try Native.init(failing.allocator(), capacity);
        defer native.deinit(failing.allocator());
        try std.testing.expectEqual(capacity - 1, native.storage.rows.len);
        try std.testing.expectEqual(0, native.inputs.len);
        try std.testing.expectEqual(0, native.storage.leased_rows);
        if (capacity == 1) continue;
        var state: usize = 0;
        try native.update(1025, 1, .{ .terminal = false }, &state);
        try native.prepareInput();
        try std.testing.expectEqual(2, native.inputs.capacity);
        try std.testing.expectEqual(2, native.storage.leased_rows);
        const columns = native.inputs.slice();
        try std.testing.expectEqual(@intFromPtr(columns.items(.key).ptr), @intFromPtr(native.records.ptr));
        try std.testing.expectEqual(@intFromPtr(columns.items(.input).ptr), @intFromPtr(native.fds.ptr));
        try std.testing.expect(try native.remove(1025, 1, &state));
        try std.testing.expectEqual(0, native.storage.leased_rows);
    }
}

test "poll input: a paused EOF registration stays owned without entering poll and resumes visibly" {
    const pair = try TcpPair.init();
    defer compat.socket.close(pair.local);
    var peer_open = true;
    defer if (peer_open) compat.socket.close(pair.peer);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var native = try Native.init(failing.allocator(), 2);
    defer native.deinit(failing.allocator());
    var state: usize = 0;
    try native.update(pair.local, 1, .{ .terminal = false }, &state);
    try native.prepareInput();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    compat.socket.close(pair.peer);
    peer_open = false;
    var output: [1]compat.events.NativeEvent = undefined;
    try std.testing.expect(state != 0);
    try std.testing.expectEqual(2, native.len);
    try std.testing.expectEqual(1, native.enabled_len);
    try std.testing.expectEqual(0, try native.wait(&output, 0));
    try native.wake();
    try std.testing.expectEqual(1, try native.wait(&output, 1000));
    try std.testing.expectEqual(0, output[0].key);
    try native.update(pair.local, 1, .{ .read = true }, &state);
    try std.testing.expectEqual(2, native.enabled_len);
    try std.testing.expectEqual(1, try native.wait(&output, 1000));
    try std.testing.expectEqual(1, output[0].key);
    try std.testing.expect(output[0].flags.read or output[0].flags.terminal);
    try std.testing.expect(try native.remove(pair.local, 1, &state));
    try std.testing.expectEqual(0, state);
    try std.testing.expectEqual(1, native.len);
    try std.testing.expectEqual(1, native.enabled_len);
    try std.testing.expect(!failing.has_induced_failure);
}

fn initializeSnapshot(allocator: std.mem.Allocator) !void {
    var native = try Native.init(allocator, 258);
    defer native.deinit(allocator);
    var state: usize = 0;
    // Metadata preparation does not issue a syscall for this descriptor.
    try native.update(1025, 257, .{ .read = true }, &state);
    try native.prepareInput();
    try std.testing.expectEqual(2, native.storage.leased_rows);
    try std.testing.expect(try native.remove(1025, 257, &state));
    try std.testing.expectEqual(0, native.storage.leased_rows);
}

test "poll input: row storage and exact snapshot initialization roll back every allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initializeSnapshot, .{});
}

test "poll input: a failed snapshot returns its lease and preserves registration and unread data" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var native = try Native.init(failing.allocator(), 2);
    defer native.deinit(failing.allocator());
    var state: usize = 0;
    try native.update(endpoint.recv_sock, 1, .{ .read = true }, &state);
    endpoint.trigger();
    try compat.net.waitReadable(endpoint.recv_sock, 1000);
    failing.fail_index = failing.alloc_index;
    var output: [1]compat.events.NativeEvent = undefined;
    try std.testing.expectError(error.OutOfMemory, native.wait(&output, 0));
    try std.testing.expectEqual(0, native.storage.leased_rows);
    try std.testing.expectEqual(0, native.inputs.len);
    try std.testing.expectEqual(2, native.len);
    try std.testing.expect(state != 0 and native.storage.rows[0].state == &state);
    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expectEqual(1, try native.wait(&output, 100));
    try std.testing.expectEqual(1, output[0].key);
    try std.testing.expect(output[0].flags.read);
    try endpoint.drain();
    try std.testing.expect(try native.remove(endpoint.recv_sock, 1, &state));
    try std.testing.expectEqual(0, native.storage.leased_rows);
    try std.testing.expectEqual(0, try native.wait(&output, 0));
}

test "poll input: shared leases cover one row and one wake per owner without private capacity copies" {
    const count = 16;
    const Storage = wizdns.internals.platform.events_poll.Storage;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const storage = try Storage.create(failing.allocator(), count);
    defer storage.destroy();
    var identities: [count]compat_atomic.Value(u64) = undefined;
    for (&identities, 0..) |*identity, i| identity.* = .init(i + 1);
    var natives: [count]Native = undefined;
    var states: [count]usize = @splat(0);
    var initialized: usize = 0;
    defer for (natives[0..initialized]) |*native| native.deinit(failing.allocator());
    for (&natives, &states, 0..) |*native, *state, i| {
        native.* = try Native.initShared(.{ .owners = &identities, .incarnation = i + 1, .poll_storage = storage });
        initialized += 1;
        // Synthetic descriptors prepare metadata only; these inputs never enter wait.
        try native.update(@intCast(i + 1024), i + 1, .{ .read = true }, state);
        try native.prepareInput();
        try std.testing.expectEqual(2, native.inputs.len);
    }
    try std.testing.expectEqual(count, storage.rows.len);
    try std.testing.expectEqual(2 * count, storage.leased_rows);
    try std.testing.expectError(error.InvalidEventRegistration, natives[0].update(1025, 2, .{ .write = true }, &states[1]));
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (&natives, &states, 0..) |*native, *state, i| {
        try native.update(@intCast(i + 1024), i + 1, .{ .terminal = false }, state);
        try std.testing.expectEqual(1, native.enabled_len);
        try native.update(@intCast(i + 1024), i + 1, .{ .read = true }, state);
        try std.testing.expectEqual(2, native.enabled_len);
        try std.testing.expect(try native.remove(@intCast(i + 1024), i + 1, state));
    }
    try std.testing.expectEqual(0, storage.leased_rows);
    try std.testing.expect(!failing.has_induced_failure);
}

test "poll input: concurrent owners rebuild distinct snapshots and return the shared row budget" {
    const count = 4;
    const Storage = wizdns.internals.platform.events_poll.Storage;
    const Worker = struct {
        native: Native,
        endpoint: compat.wakeup.WakeupSocket,
        key: usize,
        state: usize = 0,
        err: ?anyerror = null,
        fn execute(self: *@This()) !void {
            for (0..100) |_| {
                try self.native.update(self.endpoint.recv_sock, self.key, .{ .read = true }, &self.state);
                defer _ = self.native.remove(self.endpoint.recv_sock, self.key, &self.state) catch unreachable;
                self.endpoint.trigger();
                try compat.net.waitReadable(self.endpoint.recv_sock, 1000);
                var output: [1]compat.events.NativeEvent = undefined;
                try std.testing.expectEqual(1, try self.native.wait(&output, 100));
                try std.testing.expectEqual(self.key, output[0].key);
                try std.testing.expect(output[0].flags.read);
                try self.endpoint.drain();
            }
        }
        fn run(self: *@This()) void {
            self.execute() catch |err| {
                self.err = err;
            };
        }
    };
    const storage = try Storage.create(std.testing.allocator, count);
    defer storage.destroy();
    var identities: [count]compat_atomic.Value(u64) = undefined;
    for (&identities, 0..) |*identity, i| identity.* = .init(i + 1);
    var workers: [count]Worker = undefined;
    var initialized: usize = 0;
    defer for (workers[0..initialized]) |*worker| {
        worker.native.deinit(std.testing.allocator);
        worker.endpoint.deinit();
    };
    for (&workers, 0..) |*worker, i| {
        var native = try Native.initShared(.{ .owners = &identities, .incarnation = i + 1, .poll_storage = storage });
        const endpoint = compat.wakeup.WakeupSocket.init() catch |err| {
            native.deinit(std.testing.allocator);
            return err;
        };
        worker.* = .{ .native = native, .endpoint = endpoint, .key = i + 1 };
        initialized += 1;
    }
    var threads: [count]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    for (&threads, &workers) |*thread, *worker| {
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        started += 1;
    }
    for (threads) |thread| thread.join();
    started = 0;
    for (workers) |worker| try std.testing.expect(worker.err == null);
    try std.testing.expectEqual(0, storage.leased_rows);
}
