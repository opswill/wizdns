// Request tracker cancellation, deadline cache and timeout ownership contracts.
const std = @import("std");
const clients = @import("wizdns").internals.outbound.dns_client;
const tracker = clients.async_request_tracker;

const Request = struct { token: u64, deadline_ns: u64, handle: *bool };
const Tracker = struct {
    requests: tracker.Records(tracker.Record),
    client: struct {
        pub fn cancelAsync(_: @This(), handle: *bool) void {
            handle.* = true;
        }
    } = .{},
};

test "request tracker: canceled deadlines, new work and timeout OOM preserve ownership" {
    const allocator = std.testing.allocator;
    var state = Tracker{ .requests = try tracker.Records(tracker.Record).initOwned(allocator, 4) };
    defer state.requests.deinit();
    var canceled = [_]bool{ false, false };
    tracker.registerReserved(&state, try state.requests.reserve(), Request{ .token = 1, .deadline_ns = 10, .handle = &canceled[0] });
    tracker.cancelByToken(&state, 1);
    try std.testing.expect(canceled[0]);
    try std.testing.expect(state.requests.nextDeadline() == null);
    try std.testing.expect(!state.requests.deadline_dirty);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try std.testing.expect(!try tracker.expireTimedOutToResponses(&state, 100, allocator, &out));
    try std.testing.expectEqual(@as(usize, 1), state.requests.count);

    tracker.registerReserved(&state, try state.requests.reserve(), Request{ .token = 2, .deadline_ns = 200, .handle = &canceled[1] });
    try std.testing.expectEqual(@as(?u64, 200), state.requests.nextDeadline());
    _ = state.requests.remove(1).?;
    try std.testing.expect(state.requests.get(2) != null);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, tracker.expireTimedOutToResponses(&state, 200, failing.allocator(), &out));
    try std.testing.expect(!canceled[1]);
    try std.testing.expectEqual(@as(usize, 1), state.requests.count);
    try std.testing.expect(try tracker.expireTimedOutToResponses(&state, 200, allocator, &out));
    try std.testing.expect(canceled[1]);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(u64, 2), out.items[0].token);
    try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
    try std.testing.expect(state.requests.nextDeadline() == null);
    try std.testing.expectEqual(@as(usize, 0), state.requests.count);
}

test "request tracker: removing earliest completion preserves later deadlines without expiry" {
    const allocator = std.testing.allocator;
    var state = Tracker{ .requests = try tracker.Records(tracker.Record).initOwned(allocator, 4) };
    defer state.requests.deinit();
    var canceled = [_]bool{ false, false, false };
    for ([_]u64{ 10, 30, 20 }, 0..) |deadline, idx| {
        tracker.registerReserved(&state, try state.requests.reserve(), Request{ .token = idx + 1, .deadline_ns = deadline, .handle = &canceled[idx] });
    }
    _ = state.requests.remove(1).?;
    try std.testing.expect(state.requests.deadline_dirty);
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expect(!try tracker.expireTimedOutToResponses(&state, 19, failing.allocator(), &out));
    try std.testing.expectEqual(@as(?u64, 20), state.requests.nextDeadline());
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectEqualSlices(bool, &.{ false, false, false }, &canceled);
    try std.testing.expect(try tracker.expireTimedOutToResponses(&state, 20, allocator, &out));
    try std.testing.expectEqual(@as(u64, 3), out.items[0].token);
    try std.testing.expectEqual(@as(?u64, 30), state.requests.nextDeadline());
    tracker.cancelByToken(&state, 2);
    try std.testing.expect(!try tracker.expireTimedOutToResponses(&state, 30, failing.allocator(), &out));
    try std.testing.expect(state.requests.nextDeadline() == null);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
}
