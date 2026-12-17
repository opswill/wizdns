// Backend selection falls back only for unavailable capabilities, not operational failures.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const events = compat.events;
const Poll = wizdns.internals.platform.events_poll.Native;
const Selection = wizdns.internals.platform.events_select.Selection;

fn Unavailable(comptime failure: anyerror) type {
    return struct {
        const Self = @This();
        pub fn init(_: std.mem.Allocator, _: usize) anyerror!Self {
            return failure;
        }
        pub fn deinit(_: *Self, _: std.mem.Allocator) void {
            unreachable;
        }
        pub fn update(_: *Self, _: compat.socket.socket_t, _: usize, _: events.Interest, _: *usize) anyerror!void {
            unreachable;
        }
        pub fn remove(_: *Self, _: compat.socket.socket_t, _: usize, _: *usize) anyerror!bool {
            unreachable;
        }
        pub fn wait(_: *Self, _: []events.NativeEvent, _: i32) anyerror!usize {
            unreachable;
        }
        pub fn wake(_: *Self) anyerror!void {
            unreachable;
        }
    };
}

test "event selection: missing platform capability falls back with explicit reason" {
    const Backend = events.EventBackend(Unavailable(error.UnsupportedEventBackend));
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try std.testing.expect(backend.native.implementation == .poll);
    try std.testing.expectEqual(error.UnsupportedEventBackend, backend.native.fallback_reason.?);
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    try backend.register(endpoint.recv_sock, .{ .slot = 0, .token = 4 }, .{ .read = true });
    try backend.modify(endpoint.recv_sock, .{ .slot = 0, .token = 4 }, .{ .read = true });
    endpoint.trigger();
    var output: [1]events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
    try std.testing.expectEqual(@as(u64, 4), output[0].ready.token);
    try backend.unregister(endpoint.recv_sock, .{ .slot = 0, .token = 4 });
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 0));
    try std.testing.expectEqual(@as(u64, 4), output[0].detached);
    try backend.wake();
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
    try std.testing.expect(output[0] == .wake);
}

test "event selection: resource and unexpected failures are never hidden by fallback" {
    inline for (.{ error.SystemResources, error.OutOfMemory, error.Unexpected }) |failure| {
        const Backend = events.EventBackend(Unavailable(failure));
        try std.testing.expectError(failure, backend_fixture.initBackend(Backend, std.testing.allocator, 1));
    }
}

test "event selection: available preferred capability is selected without a fallback reason" {
    const Preferred = struct {
        pub fn init(_: std.mem.Allocator, _: usize) !@This() {
            return .{};
        }
        pub fn deinit(_: *@This(), _: std.mem.Allocator) void {}
    };
    var records: [1]Selection(Preferred).Record = undefined;
    var selected = try Selection(Preferred).init(std.testing.allocator, &records, null);
    defer selected.deinit(std.testing.allocator);
    try std.testing.expect(selected.implementation == .preferred);
    try std.testing.expect(selected.fallback_reason == null);
}

test "event selection: platforms without a preferred backend directly select poll" {
    const Backend = events.EventBackend(Poll);
    var backend_state = try backend_fixture.initBackend(Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    try std.testing.expect(backend.native.implementation == .poll);
    try std.testing.expectEqual(error.UnsupportedEventBackend, backend.native.fallback_reason.?);
    try backend.wake();
    var output: [1]events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
    try std.testing.expect(output[0] == .wake);
}

const CountedWake = struct {
    wake_calls: usize = 0,
    pending: bool = false,
    empty_return: bool = false,
    failure: ?anyerror = null,
    after_drain: ?struct { context: *anyopaque, call: *const fn (*anyopaque) anyerror!void } = null,

    pub fn init(_: std.mem.Allocator, _: usize) !CountedWake {
        return .{};
    }
    pub fn deinit(_: *CountedWake, _: std.mem.Allocator) void {}
    pub fn wait(self: *CountedWake, output: []events.NativeEvent, _: i32) !usize {
        if (self.empty_return or !self.pending) return 0;
        self.pending = false;
        if (self.after_drain) |hook| {
            self.after_drain = null;
            try hook.call(hook.context);
        }
        output[0] = .{ .key = 0, .flags = .{ .read = true } };
        return 1;
    }
    pub fn wake(self: *CountedWake) !void {
        self.wake_calls += 1;
        if (self.failure) |failure| return failure;
        self.pending = true;
    }
};

test "event selection: repeated publications use one native wake until consumed" {
    var records: [1]Selection(CountedWake).Record = undefined;
    var selected = try Selection(CountedWake).init(std.testing.allocator, &records, null);
    defer selected.deinit(std.testing.allocator);
    var output: [1]events.NativeEvent = undefined;
    for (0..3) |round| {
        for (0..64) |_| try selected.wake();
        try std.testing.expectEqual(round + 1, selected.implementation.preferred.wake_calls);
        selected.implementation.preferred.empty_return = true;
        try std.testing.expectEqual(@as(usize, 0), try selected.wait(&output, 0));
        try selected.wake();
        try std.testing.expectEqual(round + 1, selected.implementation.preferred.wake_calls);
        selected.implementation.preferred.empty_return = false;
        try std.testing.expectEqual(@as(usize, 1), try selected.wait(&output, 0));
        try std.testing.expectEqual(@as(usize, 0), output[0].key);
        try std.testing.expectEqual(@as(usize, 0), try selected.wait(&output, 0));
    }
}

test "event selection: publication after native drain is covered before owner consumption" {
    const Selected = Selection(CountedWake);
    const Publication = struct {
        selected: *Selected,
        published: usize = 0,
        fn publish(raw: *anyopaque) !void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.published += 1;
            try self.selected.wake();
        }
    };
    var records: [1]Selected.Record = undefined;
    var selected = try Selected.init(std.testing.allocator, &records, null);
    defer selected.deinit(std.testing.allocator);
    var publication: Publication = .{ .selected = &selected };
    try selected.wake();
    selected.implementation.preferred.after_drain = .{ .context = &publication, .call = Publication.publish };
    var output: [1]events.NativeEvent = undefined;
    try std.testing.expectEqual(@as(usize, 1), try selected.wait(&output, 0));
    try std.testing.expectEqual(@as(usize, 0), output[0].key);
    try std.testing.expectEqual(@as(usize, 1), publication.published);
    try std.testing.expectEqual(@as(usize, 1), selected.implementation.preferred.wake_calls);
    try Publication.publish(&publication);
    try std.testing.expectEqual(@as(usize, 2), selected.implementation.preferred.wake_calls);
    try std.testing.expectEqual(@as(usize, 1), try selected.wait(&output, 0));
    try std.testing.expectEqual(@as(usize, 2), publication.published);
}

test "event selection: unsuccessful native wake never suppresses later notification" {
    var records: [1]Selection(CountedWake).Record = undefined;
    var selected = try Selection(CountedWake).init(std.testing.allocator, &records, null);
    defer selected.deinit(std.testing.allocator);
    selected.implementation.preferred.failure = error.EventWakeFailed;
    try std.testing.expectError(error.EventWakeFailed, selected.wake());
    selected.implementation.preferred.failure = null;
    try selected.wake();
    try std.testing.expectEqual(@as(usize, 2), selected.implementation.preferred.wake_calls);
    var output: [1]events.NativeEvent = undefined;
    try std.testing.expectEqual(@as(usize, 1), try selected.wait(&output, 0));
}

test "event selection: caller records cover the highest key and survive repeated allocation-free lifetimes" {
    const Preferred = struct {
        pub fn init(_: std.mem.Allocator, capacity: usize) !@This() {
            try std.testing.expectEqual(258, capacity);
            return .{};
        }
        pub fn deinit(_: *@This(), _: std.mem.Allocator) void {}
        pub fn update(_: *@This(), _: compat.socket.socket_t, key: usize, _: events.Interest, state: *usize) !void {
            state.* = key;
        }
        pub fn remove(_: *@This(), _: compat.socket.socket_t, _: usize, state: *usize) !bool {
            state.* = 0;
            return true;
        }
    };
    const Selected = Selection(Preferred);
    var records: [257]Selected.Record = undefined;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    for (0..2) |_| {
        var selected = try Selected.init(failing.allocator(), &records, null);
        defer selected.deinit(failing.allocator());
        try std.testing.expectEqual(@intFromPtr(&records), @intFromPtr(selected.records.ptr));
        var state: usize = 0;
        try selected.update(7, records.len, .{ .read = true }, &state);
        try std.testing.expectEqual(records.len, state);
        try std.testing.expectEqual(&state, records[records.len - 1].caller_state.?);
        try std.testing.expect(try selected.remove(7, records.len, &state));
        try std.testing.expectEqual(0, state);
    }
    for (records) |record| try std.testing.expect(!record.live and record.caller_state == null);
    try std.testing.expectEqual(0, failing.alloc_index);
    try std.testing.expect(!failing.has_induced_failure);
}

test "event selection: concurrent mailbox and shared queue wakes never lose empty-to-nonempty notifications" {
    const OwnerLoop = wizdns.runtime.owner_loop.OwnerLoop(events.Backend, void);
    const Mailbox = wizdns.runtime.owner_mailbox.Mailbox(usize, noreturn, noreturn, void);
    const SharedQueue = wizdns.runtime.shared_queue.Queue(usize);
    const total: usize = 8192;

    {
        var loop = try OwnerLoop.init(std.testing.allocator, 1, 1);
        defer loop.deinit();
        var mailbox = try Mailbox.init(std.testing.allocator, 32, try wizdns.runtime.owner_mailbox.nextIncarnation());
        defer {
            mailbox.requestStop(&loop) catch unreachable;
            mailbox.deinit();
        }
        var consumed = std.atomic.Value(usize).init(0);
        var failed = std.atomic.Value(bool).init(false);
        const Consumer = struct {
            fn run(l: *OwnerLoop, m: *Mailbox, count: *std.atomic.Value(usize), err_flag: *std.atomic.Value(bool)) void {
                var batch: [32]Mailbox.Message = undefined;
                while (count.load(.seq_cst) < total and !err_flag.load(.seq_cst)) {
                    const drained = m.drainTo(&batch);
                    for (batch[0..drained]) |msg| {
                        m.release(msg.ticket) catch unreachable;
                    }
                    if (drained != 0) {
                        _ = count.fetchAdd(drained, .seq_cst);
                        continue;
                    }
                    if (m.hasPending()) continue;
                    const waited_from = wizdns.platform.compat.time.monotonicNs();
                    const woke = l.wait(2000) catch {
                        err_flag.store(true, .seq_cst);
                        return;
                    };
                    if (!woke and wizdns.platform.compat.time.monotonicNs() -| waited_from >= 1500 * std.time.ns_per_ms and count.load(.seq_cst) < total) {
                        err_flag.store(true, .seq_cst);
                        return;
                    }
                }
            }
        };
        const thread = try std.Thread.spawn(.{}, Consumer.run, .{ &loop, &mailbox, &consumed, &failed });
        var joined = false;
        defer if (!joined) {
            failed.store(true, .seq_cst);
            loop.wake() catch {};
            thread.join();
        };
        for (0..total) |i| {
            while (true) {
                if (failed.load(.seq_cst)) break;
                const published = mailbox.submit(i, &loop) catch |err| switch (err) {
                    error.CapacityExceeded => {
                        std.Thread.yield() catch {};
                        continue;
                    },
                    else => return err,
                };
                try std.testing.expectEqual(@as(?anyerror, null), published.wake_error);
                break;
            }
            if (failed.load(.seq_cst)) break;
        }
        thread.join();
        joined = true;
        try std.testing.expect(!failed.load(.seq_cst));
        try std.testing.expectEqual(total, consumed.load(.seq_cst));
    }

    {
        var loop = try OwnerLoop.init(std.testing.allocator, 1, 1);
        defer loop.deinit();
        var storage = try SharedQueue.Storage.init(std.testing.allocator, 32);
        defer storage.deinit();
        var queue = SharedQueue.init(&storage);
        defer queue.deinit();
        var consumed = std.atomic.Value(usize).init(0);
        var failed = std.atomic.Value(bool).init(false);
        const Consumer = struct {
            fn run(l: *OwnerLoop, q: *SharedQueue, count: *std.atomic.Value(usize), err_flag: *std.atomic.Value(bool)) void {
                var batch: [32]usize = undefined;
                while (count.load(.seq_cst) < total and !err_flag.load(.seq_cst)) {
                    const drained = q.drainTo(&batch);
                    if (drained != 0) {
                        _ = count.fetchAdd(drained, .seq_cst);
                        continue;
                    }
                    if (q.len() != 0) continue;
                    const waited_from = wizdns.platform.compat.time.monotonicNs();
                    const woke = l.wait(2000) catch {
                        err_flag.store(true, .seq_cst);
                        return;
                    };
                    if (!woke and wizdns.platform.compat.time.monotonicNs() -| waited_from >= 1500 * std.time.ns_per_ms and count.load(.seq_cst) < total) {
                        err_flag.store(true, .seq_cst);
                        return;
                    }
                }
            }
        };
        const thread = try std.Thread.spawn(.{}, Consumer.run, .{ &loop, &queue, &consumed, &failed });
        var joined = false;
        defer if (!joined) {
            failed.store(true, .seq_cst);
            loop.wake() catch {};
            thread.join();
        };
        for (0..total) |i| {
            while (true) {
                if (failed.load(.seq_cst)) break;
                const notify = queue.pushBatch(&.{i}) catch |err| switch (err) {
                    error.Full => {
                        std.Thread.yield() catch {};
                        continue;
                    },
                };
                if (notify) try loop.wake();
                break;
            }
            if (failed.load(.seq_cst)) break;
        }
        thread.join();
        joined = true;
        try std.testing.expect(!failed.load(.seq_cst));
        try std.testing.expectEqual(total, consumed.load(.seq_cst));
    }
}
