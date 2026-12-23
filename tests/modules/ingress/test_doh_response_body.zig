// Ingress doh response body tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const ResponseBody = @import("wizdns").runtime.response_body.ResponseBody;
const response_types = ti.ingress.doh.response_types;

test "doh.response.body: moves allocated body out of semantic response" {
    const bytes = try std.testing.allocator.dupe(u8, "dns");
    var response = response_types.DoHResponse{ .status = 200, .content_type = "application/dns-message", .body = ResponseBody.allocatorOwned(std.testing.allocator, bytes) };
    defer response.deinit();
    var body = ResponseBody.moveFrom(&response.body);
    defer body.deinit();

    try std.testing.expect(std.meta.activeTag(response.body) == .empty);
    try std.testing.expectEqualStrings("dns", body.slice());
    try std.testing.expectEqual(bytes.ptr, body.slice().ptr);
}

test "doh.response.body: borrowed local error remains borrowed" {
    var response = response_types.textError(400, "invalid");
    var body = ResponseBody.moveFrom(&response.body);
    defer body.deinit();
    defer response.deinit();

    try std.testing.expect(std.meta.activeTag(response.body) == .empty);
    try std.testing.expectEqualStrings("invalid", body.slice());
}

test "doh.response.body: deinit clears owned body" {
    const bytes = try std.testing.allocator.dupe(u8, "owned");
    var response = response_types.DoHResponse{ .status = 200, .content_type = "application/dns-message", .body = ResponseBody.allocatorOwned(std.testing.allocator, bytes) };

    response.deinit();
    response.deinit();

    try std.testing.expect(std.meta.activeTag(response.body) == .empty);
}

test "doh.response: DNS success moves the body and cancellation suppresses SERVFAIL" {
    const async_types = @import("wizdns").runtime.async_query_types;
    const allocator = std.testing.allocator;
    var result = async_types.AsyncQueryResult{
        .kind = .ok,
        .request_id = @splat(0),
        .response_body = ResponseBody.allocatorOwned(allocator, try allocator.dupe(u8, "reply")),
    };
    defer result.deinit();
    var reply = response_types.takeDnsResult(allocator, &result, null).?;
    defer reply.deinit();
    try std.testing.expectEqualStrings("reply", reply.bodySlice());
    try std.testing.expect(result.response_body == .empty);

    result.kind = .drop;
    try std.testing.expect(response_types.takeDnsResult(allocator, &result, null).?.drop);
    result.kind = .failed;
    result.err = error.Timeout;
    try std.testing.expect(response_types.takeDnsResult(allocator, &result, null) == null);
    result.input_query = &.{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 };
    var servfail = response_types.takeDnsResult(allocator, &result, null).?;
    defer servfail.deinit();
    const header = try @import("wizdns").wire.dns.parseHeader(servfail.bodySlice());
    try std.testing.expectEqual(0x1234, header.id);
    try std.testing.expectEqual(2, header.rcode);

    var flag = async_types.CancelFlag.init(true);
    try std.testing.expect(response_types.takeDnsResult(allocator, &result, &flag).?.drop);
    result.err = error.Canceled;
    try std.testing.expect(response_types.takeDnsResult(allocator, &result, null).?.drop);
}
