// Upstream async operation contract tests.

const std = @import("std");
const wizdns = @import("wizdns");

const upstream_async = wizdns.upstream.async_operation;
const ResponseBody = wizdns.runtime.response_body.ResponseBody;

fn ignoreCompletion(_: *anyopaque, _: u64, _: upstream_async.UpstreamCompletion) void {}

const CancelCounter = struct {
    called: *usize,

    fn cancel(self: *CancelCounter) void {
        self.called.* += 1;
    }
};

test "upstream.async_operation: completion deinit releases owned body" {
    const bytes = try std.testing.allocator.dupe(u8, "response");
    var completion = upstream_async.UpstreamCompletion{
        .ok = .{ .body = ResponseBody.allocatorOwned(std.testing.allocator, bytes), .effective_rcode = 0 },
    };

    completion.deinit();
    try std.testing.expect(std.meta.activeTag(completion) == .canceled);
}

test "upstream.async_operation: cancel is idempotent" {
    var called: usize = 0;
    var op = upstream_async.AsyncOperation.init(CancelCounter, .{
        .called = &called,
    }, CancelCounter.cancel);

    op.cancel();
    op.cancel();

    try std.testing.expectEqual(@as(usize, 1), called);
}

test "upstream.async_operation: submit request owns stable request id value" {
    var ctx: usize = 0;
    var req_id = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const req = upstream_async.AsyncSubmitRequest{
        .name = "example.test",
        .qtype = 1,
        .query_packet = "packet",
        .request_id = req_id,
        .generation = 9,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    };

    req_id[0] = 99;
    try std.testing.expectEqual(@as(u8, 1), req.request_id[0]);
}
