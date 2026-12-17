// Runtime poller pool tests.

const std = @import("std");
const poller_pool = @import("wizdns").runtime.poller_pool;

const FakePoller = struct {
    start_count: usize = 0,
    stop_count: usize = 0,
    accepted_jobs: std.ArrayList(usize) = .empty,
    fail_submit: bool = false,
    queue_full_once: bool = false,

    pub fn start(self: *@This()) !void {
        self.start_count += 1;
    }

    pub fn stop(self: *@This()) void {
        self.stop_count += 1;
        self.accepted_jobs.deinit(std.testing.allocator);
    }

    pub fn submitIncoming(self: *@This(), job: usize) !void {
        if (self.queue_full_once) {
            self.queue_full_once = false;
            return error.QueueFull;
        }
        if (self.fail_submit) return error.Unexpected;
        try self.accepted_jobs.append(std.testing.allocator, job);
    }
};

const FakePool = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    pollers: []FakePoller = &[_]FakePoller{},
    rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

test "runtime.poller_pool: init and stop manage poller lifecycle" {
    var pool = FakePool{};

    const init_each = struct {
        fn run(poller: *FakePoller, index: usize, _: void) !void {
            poller.* = .{};
            try poller.accepted_jobs.append(std.testing.allocator, index);
            poller.accepted_jobs.clearRetainingCapacity();
        }
    }.run;

    try poller_pool.initPollerPool(&pool, std.testing.allocator, 2, {}, init_each);
    defer if (pool.pollers.len != 0) poller_pool.stopPollerPool(&pool);

    try std.testing.expectEqual(@as(usize, 2), pool.pollers.len);
    try std.testing.expectEqual(@as(usize, 1), pool.pollers[0].start_count);
    try std.testing.expectEqual(@as(usize, 1), pool.pollers[1].start_count);

    poller_pool.stopPollerPool(&pool);
    try std.testing.expectEqual(@as(usize, 0), pool.pollers.len);
}

test "runtime.poller_pool: round robin preserves owner order and propagates publication failure" {
    var storage = [_]FakePoller{ .{}, .{}, .{} };
    var pool = FakePool{ .pollers = &storage };
    defer for (pool.pollers) |*poller| poller.stop();
    try poller_pool.submitRoundRobinJob(&pool, 11);
    try poller_pool.submitRoundRobinJob(&pool, 22);
    try std.testing.expectEqualSlices(usize, &.{11}, storage[0].accepted_jobs.items);
    try std.testing.expectEqualSlices(usize, &.{22}, storage[1].accepted_jobs.items);
    storage[2].queue_full_once = true;
    try std.testing.expectError(error.QueueFull, poller_pool.submitRoundRobinJob(&pool, 33));
    try std.testing.expectEqual(1, storage[0].accepted_jobs.items.len);
    try std.testing.expectEqual(1, storage[1].accepted_jobs.items.len);
    try std.testing.expectEqual(0, storage[2].accepted_jobs.items.len);
    storage[0].fail_submit = true;
    try std.testing.expectError(error.Unexpected, poller_pool.submitRoundRobinJob(&pool, 44));
    pool.pollers = &.{};
    try std.testing.expectError(error.QueueFull, poller_pool.submitRoundRobinJob(&pool, 55));
    pool.pollers = &storage;
}

test "runtime.poller_pool: init and start failures stop every initialized poller" {
    const FailingPoller = struct {
        stopped: *usize,
        fail_start: bool,

        pub fn start(self: *@This()) !void {
            if (self.fail_start) return error.ThreadUnavailable;
        }

        pub fn stop(self: *@This()) void {
            self.stopped.* += 1;
        }
    };
    const Context = struct {
        stopped: *usize,
        failure_index: usize,
        fail_init: bool,

        fn init(poller: *FailingPoller, index: usize, ctx: @This()) !void {
            if (ctx.fail_init and index == ctx.failure_index) return error.InitFailed;
            poller.* = .{ .stopped = ctx.stopped, .fail_start = index == ctx.failure_index };
        }
    };
    for ([_]bool{ false, true }) |fail_init| {
        for (0..3) |failure_index| {
            var stopped: usize = 0;
            var pool = struct {
                allocator: std.mem.Allocator = std.testing.allocator,
                pollers: []FailingPoller = &.{},
            }{};
            try std.testing.expectError(
                if (fail_init) error.InitFailed else error.ThreadUnavailable,
                poller_pool.initPollerPool(&pool, std.testing.allocator, 3, Context{
                    .stopped = &stopped,
                    .failure_index = failure_index,
                    .fail_init = fail_init,
                }, Context.init),
            );
            try std.testing.expectEqual(failure_index + @intFromBool(!fail_init), stopped);
            try std.testing.expectEqual(@as(usize, 0), pool.pollers.len);
        }
    }
}
