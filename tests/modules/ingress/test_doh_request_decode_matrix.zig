// Ingress doh request decode matrix tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const request_decode = ti.ingress.doh.request_decode;
const request_types = ti.ingress.doh.request_types;

fn view(method: ?request_types.HttpMethod, path: ?[]const u8, body: []const u8) request_types.DoHRequestView {
    return .{
        .protocol = .http2,
        .method = method,
        .path = path,
        .content_type = null,
        .body = body,
    };
}

test "ingress.doh.request.decode: GET returns allocator-owned DNS query" {
    const allocator = std.testing.allocator;
    const decoded = try request_decode.prepareDnsQueryWithGetScratch(
        allocator,
        view(.get, "/dns-query?dns=EjQBAA", ""),
        .borrowed,
        null,
    );
    defer decoded.deinit(allocator);

    try std.testing.expectEqual(request_types.QueryOwnership.allocator_owned, decoded.ownership);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34, 0x01, 0x00 }, decoded.bytes);
}

test "ingress.doh.request.decode: GET can decode into caller scratch" {
    const allocator = std.testing.allocator;
    var scratch: [512]u8 = undefined;
    const decoded = try request_decode.prepareDnsQueryWithGetScratch(
        allocator,
        view(.get, "/dns-query?dns=EjQBAA", ""),
        .borrowed,
        scratch[0..],
    );

    try std.testing.expectEqual(request_types.QueryOwnership.borrowed, decoded.ownership);
    try std.testing.expectEqual(@intFromPtr(scratch[0..].ptr), @intFromPtr(decoded.bytes.ptr));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34, 0x01, 0x00 }, decoded.bytes);
}

test "ingress.doh.request.decode: POST can borrow or copy body" {
    const allocator = std.testing.allocator;
    var body = [_]u8{ 0xBE, 0xEF, 0x01, 0x00 };

    const borrowed = try request_decode.prepareDnsQueryWithGetScratch(
        allocator,
        view(.post, "/dns-query", body[0..]),
        .borrowed,
        null,
    );
    try std.testing.expectEqual(request_types.QueryOwnership.borrowed, borrowed.ownership);
    try std.testing.expectEqual(@intFromPtr(body[0..].ptr), @intFromPtr(borrowed.bytes.ptr));

    const copied = try request_decode.prepareDnsQueryWithGetScratch(
        allocator,
        view(.post, "/dns-query", body[0..]),
        .allocator_owned,
        null,
    );
    defer copied.deinit(allocator);
    try std.testing.expectEqual(request_types.QueryOwnership.allocator_owned, copied.ownership);
    try std.testing.expectEqualSlices(u8, body[0..], copied.bytes);
    try std.testing.expect(copied.bytes.ptr != body[0..].ptr);
}

test "ingress.doh.request.decode: malformed views become invalid DoH request" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(
        error.InvalidDoHRequest,
        request_decode.prepareDnsQueryWithGetScratch(allocator, view(null, "/dns-query?dns=EjQBAA", ""), .borrowed, null),
    );
    try std.testing.expectError(
        error.InvalidDoHRequest,
        request_decode.prepareDnsQueryWithGetScratch(allocator, view(.get, null, ""), .borrowed, null),
    );
    try std.testing.expectError(
        error.InvalidDoHRequest,
        request_decode.prepareDnsQueryWithGetScratch(allocator, view(.get, "/dns-query?dns=not-valid-@@", ""), .borrowed, null),
    );
}
