// Stream backend failure preserves pending resources when retirement cannot be proven.
const std = @import("std");
const wizdns = @import("wizdns");
const listener = wizdns.runtime.listener;
const compat = wizdns.platform.compat;

const BackendInfo = struct {
    pub fn info(_: @This()) compat.events.BackendInfo {
        return .{ .kind = .poll, .fallback_reason = null, .migrating = false };
    }
};
const BackendLoop = struct { backend: BackendInfo = .{} };

const Backend = struct {
    loop: BackendLoop = .{},
    calls: usize = 0,
    pub fn wait(self: *@This(), _: i32) !wizdns.internals.runtime.listener.stream_owner.Batch {
        self.calls += 1;
        return error.TestBackendFailure;
    }
};

const Poller = struct {
    allocator: std.mem.Allocator,
    poller_id: usize = 0,
    runtime: listener.stream_runtime.Runtime,
    stopping: std.atomic.Value(bool) = .init(false),
    wakeup: compat.wakeup.WakeupSocket,
    event_backend: Backend = .{},
    remaining: usize = 3,
    finished: bool = false,
    close_after_failure: bool = false,

    fn process(self: *@This()) void {
        if (!self.stopping.load(.acquire)) return;
        self.remaining -= 1;
        // Prevent a regression from hanging: unnecessary waits still return.
        self.wakeup.trigger();
    }
    fn close(self: *@This()) void {
        if (self.stopping.load(.acquire)) self.close_after_failure = true;
    }
    fn done(self: *@This()) bool {
        return self.remaining == 0;
    }
    fn timeout(self: *@This(), _: u64) i32 {
        return if (self.stopping.load(.acquire) and self.remaining != 0) 0 else -1;
    }
    fn events(_: *@This()) void {}
    fn finish(self: *@This()) void {
        self.finished = true;
    }
};

test "stream backend failure returns without draining or finalizing pending resources" {
    try compat.signal.init();
    defer compat.signal.deinit();
    var connections: @import("wizdns").runtime.capacity.Capacity = .{ .limit = 8 };
    var poller: Poller = blk: {
        var runtime = try listener.stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 1 }, &connections);
        errdefer runtime.deinit();
        break :blk .{ .allocator = std.testing.allocator, .runtime = runtime, .wakeup = try compat.wakeup.WakeupSocket.init() };
    };
    defer poller.wakeup.deinit();
    defer poller.runtime.deinit();
    try std.testing.expectError(error.TestBackendFailure, listener.stream_runtime.runSharedPollerLoop(&poller, "test.stream", "tcp", Poller.process, Poller.close, Poller.done, Poller.timeout, Poller.events, Poller.finish));
    try std.testing.expect(!poller.finished);
    try std.testing.expect(!poller.close_after_failure);
    try std.testing.expect(poller.stopping.load(.acquire));
    try std.testing.expect(compat.signal.hasFailure());
    try std.testing.expectEqual(@as(usize, 3), poller.remaining);
    try std.testing.expectEqual(@as(usize, 1), poller.event_backend.calls);
}

test "stream poll slot removal unregisters zero-interest socket" {
    const EventBackend = struct {
        removed: usize = 0,
        pub fn unregister(self: *@This(), _: usize) void {
            self.removed += 1;
        }
    };
    const Conn = struct { slot_index: ?usize = 1 };
    const State = struct {
        allocator: std.mem.Allocator,
        event_backend: EventBackend = .{},
    };
    var state: State = .{ .allocator = std.testing.allocator };
    var conn: Conn = .{};
    listener.stream_poller.removePollSlot(&state, &conn);
    try std.testing.expectEqual(@as(usize, 1), state.event_backend.removed);
    try std.testing.expectEqual(@as(?usize, null), conn.slot_index);
}
