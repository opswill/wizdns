// Ingress doh request validation tests.

const std = @import("std");
const wizdns = @import("wizdns");
const ti = @import("wizdns").internals;

const doh_request_types = ti.ingress.doh.request_types;
const doh_request_validate = ti.ingress.doh.request_validate;
const doh_protocol = wizdns.wire.doh;

test "ingress.doh.request.validate: HTTP methods are case-sensitive" {
    try std.testing.expectEqual(doh_request_types.HttpMethod.get, doh_request_types.HttpMethod.fromSlice("GET"));
    try std.testing.expectEqual(doh_request_types.HttpMethod.post, doh_request_types.HttpMethod.fromSlice("POST"));
    try std.testing.expectEqual(doh_request_types.HttpMethod.other, doh_request_types.HttpMethod.fromSlice("post"));
    try std.testing.expectEqual(doh_request_types.HttpMethod.other, doh_request_types.HttpMethod.fromSlice("PUT"));
    try std.testing.expectEqualStrings("GET", doh_request_types.HttpMethod.get.asSlice());
}

test "ingress.doh.request.validate: validates metadata and POST content type" {
    const get_meta = try doh_request_validate.validateRequestMeta(.{
        .method = .get,
        .path = "/dns-query?dns=abc",
        .content_type = null,
    });
    try std.testing.expectEqual(doh_request_types.HttpMethod.get, get_meta.method);
    try std.testing.expectEqualStrings("/dns-query?dns=abc", get_meta.path);
    const valid_post = try doh_request_validate.validateRequestMeta(.{
        .method = .post,
        .path = "/dns-query",
        .content_type = "application/dns-message; charset=binary",
    });
    try std.testing.expectEqual(doh_request_types.HttpMethod.post, valid_post.method);
    try std.testing.expectEqualStrings("/dns-query", valid_post.path);
    const Case = struct { meta: doh_request_validate.RequestMeta, expected: anyerror };
    for ([_]Case{
        .{ .meta = .{ .method = null, .path = "/dns-query", .content_type = null }, .expected = error.MissingMethod },
        .{ .meta = .{ .method = .get, .path = null, .content_type = null }, .expected = error.MissingPath },
        .{ .meta = .{ .method = .other, .path = "/dns-query", .content_type = null }, .expected = error.UnsupportedMethod },
    }) |case| {
        try std.testing.expectError(case.expected, doh_request_validate.validateRequestMeta(case.meta));
    }

    try std.testing.expectError(error.MissingContentType, doh_request_validate.validateRequestMeta(.{
        .method = .post,
        .path = "/dns-query",
        .content_type = null,
    }));

    try std.testing.expectError(error.InvalidContentType, doh_request_validate.validateRequestMeta(.{
        .method = .post,
        .path = "/dns-query",
        .content_type = "application/json",
    }));
}

test "ingress.doh.request.validate: dns message content-type parser tolerates parameters" {
    try std.testing.expect(doh_protocol.isDnsMessageContentType("application/dns-message"));
    try std.testing.expect(doh_protocol.isDnsMessageContentType(" application/dns-message ; charset=binary "));
    try std.testing.expect(!doh_protocol.isDnsMessageContentType("text/plain"));
}

test "ingress.doh.request.decode: protocol GET parser decodes dns query from path" {
    const allocator = std.testing.allocator;
    const raw = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    const encoded = "EjQBAAABAAAAAAAA";
    const parsed = try doh_protocol.parseDnsQueryFromParts(
        allocator,
        "GET",
        "/dns-query?dns=" ++ encoded,
        "",
        .borrow,
    );
    defer allocator.free(parsed);

    try std.testing.expectEqualSlices(u8, &raw, parsed);
}

test "ingress.doh.request.decode: protocol POST parser borrows body for dns-message" {
    const body = [_]u8{
        0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    const parsed = try doh_protocol.parseDnsQueryFromParts(
        std.testing.allocator,
        "POST",
        "/dns-query",
        body[0..],
        .borrow,
    );

    try std.testing.expectEqual(@intFromPtr(body[0..].ptr), @intFromPtr(parsed.ptr));
    try std.testing.expectEqualSlices(u8, body[0..], parsed);
}

test "ingress.doh.request.decode: protocol parser rejects invalid targets and methods" {
    try std.testing.expectError(error.InvalidPath, doh_protocol.parseDnsQueryFromParts(
        std.testing.allocator,
        "POST",
        "/dns-queryevil",
        "dns-message",
        .borrow,
    ));
    try std.testing.expectError(error.InvalidPath, doh_protocol.parseDnsQueryFromParts(
        std.testing.allocator,
        "POST",
        "authority/dns-query",
        "dns-message",
        .borrow,
    ));
    try std.testing.expectError(error.MethodNotAllowed, doh_protocol.parseDnsQueryFromParts(
        std.testing.allocator,
        "post",
        "/dns-query",
        "dns-message",
        .borrow,
    ));
}

test "DoH absolute targets require an authority and a real dns-query path" {
    const allocator = std.testing.allocator;
    const parsed = try doh_protocol.parseDnsQueryFromParts(allocator, "GET", "https://[::1]:443/dns-query?dns=AQID", "", .borrow);
    defer allocator.free(parsed);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, parsed);

    for ([_][]const u8{ "https:///dns-query", "http://example.test?next=/dns-query", "https://example.test#/dns-query" }) |target| {
        try std.testing.expectError(error.InvalidPath, doh_protocol.parseDnsQueryFromParts(allocator, "POST", target, "dns", .borrow));
    }
}
