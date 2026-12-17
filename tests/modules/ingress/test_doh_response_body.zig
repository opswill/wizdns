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
