// Runtime cancel flag tests.

const std = @import("std");
const wizdns = @import("wizdns");

const CancelFlag = wizdns.runtime.async_query_types.CancelFlag;

const Counter = struct {
    count: usize = 0,
    retain_count: usize = 0,
    release_count: usize = 0,

    fn cancel(ctx: *anyopaque) void {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        self.count += 1;
    }

    fn retain(ctx: *anyopaque) void {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        self.retain_count += 1;
    }

    fn release(ctx: *anyopaque) void {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        self.release_count += 1;
    }
};

test "runtime.cancel_flag: cancel calls attached hook once" {
    var flag = CancelFlag.init(false);
    var counter = Counter{};

    flag.attachCancel(&counter, Counter.cancel, Counter.retain, Counter.release);
    flag.cancel();
    flag.cancel();

    try std.testing.expect(flag.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), counter.count);
    try std.testing.expectEqual(@as(usize, 1), counter.retain_count);
    try std.testing.expectEqual(@as(usize, 1), counter.release_count);
}

test "runtime.cancel_flag: detach prevents stale cancel hook" {
    var flag = CancelFlag.init(false);
    var counter = Counter{};

    flag.attachCancel(&counter, Counter.cancel, Counter.retain, Counter.release);
    flag.detachCancel(&counter);
    flag.cancel();

    try std.testing.expectEqual(@as(usize, 0), counter.count);
    try std.testing.expectEqual(@as(usize, 0), counter.retain_count);
    try std.testing.expectEqual(@as(usize, 0), counter.release_count);
}

test "runtime.cancel_flag: attach to canceled flag leases callback context" {
    var flag = CancelFlag.init(true);
    var counter = Counter{};

    flag.attachCancel(&counter, Counter.cancel, Counter.retain, Counter.release);

    try std.testing.expectEqual(@as(usize, 1), counter.count);
    try std.testing.expectEqual(@as(usize, 1), counter.retain_count);
    try std.testing.expectEqual(@as(usize, 1), counter.release_count);
}
