// Runtime response body tests.

const std = @import("std");
const wizdns = @import("wizdns");

const ResponseBody = wizdns.runtime.response_body.ResponseBody;
const query_result = wizdns.runtime.listener.query_result;

test "runtime.response_body: borrowed body has no allocator side effect" {
    var body = ResponseBody.borrowed("static");
    try std.testing.expectEqualStrings("static", body.slice());
    body.deinit();
    try std.testing.expectEqual(@as(usize, 0), body.slice().len);
}

test "runtime.response_body: moveFrom transfers ownership" {
    const bytes = try std.testing.allocator.dupe(u8, "owned");
    var src = ResponseBody.allocatorOwned(std.testing.allocator, bytes);
    var dst = ResponseBody.moveFrom(&src);
    defer dst.deinit();

    try std.testing.expectEqual(@as(usize, 0), src.slice().len);
    try std.testing.expectEqualStrings("owned", dst.slice());
}

test "runtime.query_result: moves canonical response body" {
    const bytes = try std.testing.allocator.dupe(u8, "direct");
    var result = query_result.QueryResult{
        .response_body = ResponseBody.allocatorOwned(std.testing.allocator, bytes),
    };
    var body = result.moveBody();
    defer body.deinit();

    try std.testing.expect(std.meta.activeTag(result.response_body) == .empty);
    try std.testing.expectEqualStrings("direct", body.slice());
}

test "runtime.query_result: deinit clears response ownership" {
    const bytes = try std.testing.allocator.dupe(u8, "cleanup");
    var result = query_result.QueryResult{
        .response_body = ResponseBody.allocatorOwned(std.testing.allocator, bytes),
        .drop = true,
    };

    result.deinit();
    result.deinit();

    try std.testing.expect(std.meta.activeTag(result.response_body) == .empty);
    try std.testing.expect(!result.drop);
}

test "runtime.query_result: SERVFAIL construction releases owner on failure" {
    try std.testing.expect(query_result.buildServfailResponse(std.testing.allocator, &.{}) == null);

    const query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0 };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expect(query_result.buildServfailBody(failing.allocator(), &query) == null);
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);

    var result = query_result.buildServfailResponse(std.testing.allocator, &query) orelse return error.MissingServfail;
    defer result.deinit();
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x81, 0x02, 0, 0, 0, 0, 0, 0, 0, 0 }, result.bodySlice());
}
