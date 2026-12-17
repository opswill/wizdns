// Classic DoH fixture readers validate the production HTTP framing before accepting a DNS reply.
const std = @import("std");
const wizdns = @import("wizdns");
const reader = @import("../../cases/support/dns_client_classic.zig").readDohHttp1Response;
const Pair = @import("../../support/tls/nonblocking_pair.zig").Pair;

test "support: classic DoH reader rejects malformed status framing and oversized payload declarations" {
    const allocator = std.testing.allocator;
    const query = try @import("../../support/dns/dns_helpers.zig").buildDnsQuery(allocator, 0xC101, "classic.fixture.test", 1);
    defer allocator.free(query);
    const body = try wizdns.wire.dns.buildRejectResponse(query, 3, allocator);
    defer allocator.free(body);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const headers = arena.allocator();
    const Case = struct { head: []const u8, expected: ?anyerror = null, qname: []const u8 = "classic.fixture.test" };
    for ([_]Case{
        .{ .head = try headers.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{body.len}) },
        .{ .head = try headers.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{body.len}), .qname = "other.fixture.test", .expected = error.InvalidDnsResponse },
        .{ .head = try headers.print("HTTP/1.1 200x\r\nContent-Length: {d}\r\n\r\n", .{body.len}), .expected = error.InvalidResponse },
        .{ .head = try headers.print("HTTP/1.1 200 OK\r\nContent-Length: +{d}\r\n\r\n", .{body.len}), .expected = error.InvalidContentLength },
        .{ .head = try headers.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nContent-Length: {d}\r\n\r\n", .{ body.len, body.len + 1 }), .expected = error.InvalidContentLength },
        .{ .head = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n", .expected = error.PayloadTooLarge },
        .{ .head = try headers.print("HTTP/1.1 200 OK\r\nBroken-Header\r\nContent-Length: {d}\r\n\r\n", .{body.len}), .expected = error.InvalidResponse },
        .{ .head = try headers.print("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: {d}\r\n\r\n", .{body.len}), .expected = error.UnsupportedTransferEncoding },
        .{ .head = try headers.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{body.len - 1}), .expected = error.InvalidResponse },
    }) |case| {
        var pair = try Pair.init();
        defer pair.deinit();
        const response = try allocator.print("{s}{s}", .{ case.head, body });
        defer allocator.free(response);
        try wizdns.internals.transport.io.stream.tlsWriteAll(&pair.server, response, 1000);
        if (case.expected) |expected| {
            try std.testing.expectError(expected, reader(&pair.client, case.qname, 3, 0xC101, 1000));
        } else try reader(&pair.client, case.qname, 3, 0xC101, 1000);
    }
}

test "support: expired TLS read deadline leaves buffered input available for the next read" {
    const runtime = @import("../../cases/support/dns_client_runtime.zig");
    var pair = try Pair.init();
    defer pair.deinit();
    try runtime.transport_io.tlsWriteAll(&pair.server, "ok", 1000);
    var body: [2]u8 = undefined;
    try std.testing.expectError(error.Timeout, runtime.tlsReadExact(&pair.client, &body, runtime.time.monotonicNs() - 1));
    try runtime.tlsReadExact(&pair.client, &body, runtime.net.makeDeadlineNs(1000));
    try std.testing.expectEqualStrings("ok", &body);
}
