// Wire http1 helpers tests.

const std = @import("std");
const wizdns = @import("wizdns");

const http1 = wizdns.wire.http1;

test "wire.http1: status and header token parsing is case insensitive" {
    try std.testing.expectEqual(@as(?u16, 200), http1.parseStatusCode("HTTP/1.1 200 OK"));
    try std.testing.expectEqual(@as(?u16, 503), http1.parseStatusCode("HTTP/1.1 503"));
    try std.testing.expectEqual(@as(?u16, null), http1.parseStatusCode("broken"));
    try std.testing.expectEqual(@as(?u16, null), http1.parseStatusCode("HTTP/1.1 nope"));
    try std.testing.expectEqual(@as(?u16, null), http1.parseStatusCode("garbage 200 OK"));
    try std.testing.expectEqual(@as(?u16, null), http1.parseStatusCode("HTTP/1.1 20 OK"));
    try std.testing.expectEqual(@as(?u16, null), http1.parseStatusCode("HTTP/1.1 2000 OK"));

    const headers =
        "Content-Type: application/dns-message\r\n" ++
        "Connection: keep-alive, Upgrade\r\n" ++
        "Transfer-Encoding: gzip, chunked\r\n";

    try std.testing.expectEqualStrings("application/dns-message", http1.findHeaderValue(headers, "content-type").?);
    try std.testing.expect(http1.hasHeaderToken(headers, "connection", "upgrade"));
    try std.testing.expect(http1.hasHeaderToken(headers, "transfer-encoding", "CHUNKED"));
    try std.testing.expect(!http1.hasHeaderToken(headers, "transfer-encoding", "identity"));

    const repeated_headers =
        "Connection: keep-alive\r\n" ++
        "Connection: upgrade, close\r\n";
    try std.testing.expect(http1.hasHeaderToken(repeated_headers, "connection", "close"));

    try std.testing.expectEqual(@as(?usize, 4), try http1.parseContentLength("Content-Length: 4, 4\r\nContent-Length: 4\r\n"));
    try std.testing.expectError(error.InvalidContentLength, http1.parseContentLength("Content-Length: 4\r\nContent-Length: 5\r\n"));
    try std.testing.expectError(error.InvalidContentLength, http1.parseContentLength("Content-Length: +4\r\n"));

    try std.testing.expect(try http1.usesChunkedTransferEncoding("Transfer-Encoding: chunked\r\n"));
    try std.testing.expectError(error.InvalidResponse, http1.usesChunkedTransferEncoding("Transfer-Encoding: gzip, chunked\r\n"));
    try std.testing.expectError(error.InvalidResponse, http1.usesChunkedTransferEncoding("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"));
}

test "wire.http1: response header block enforces its wire limit" {
    try std.testing.expectEqual(@as(?usize, 8), try http1.findHeaderBlockEnd("a: b\r\n\r\nbody"));

    const allocator = std.testing.allocator;
    const unterminated = try allocator.alloc(u8, http1.MAX_HEADER_BYTES + 1);
    defer allocator.free(unterminated);
    @memset(unterminated, 'x');
    try std.testing.expectError(error.ResponseHeadersTooLarge, http1.findHeaderBlockEnd(unterminated));

    const terminated = try allocator.alloc(u8, http1.MAX_HEADER_BYTES + 4);
    defer allocator.free(terminated);
    @memset(terminated, 'x');
    @memcpy(terminated[terminated.len - 4 ..], "\r\n\r\n");
    try std.testing.expectError(error.ResponseHeadersTooLarge, http1.findHeaderBlockEnd(terminated));
}

test "wire.http1: rejects malformed response header lines" {
    try std.testing.expectEqual(@as(u16, 204), (try http1.parseResponseHead("HTTP/1.1 204 No Content")).status_code);
    try std.testing.expectError(error.InvalidResponse, http1.parseResponseHead("HTTP/1.1 200 OK\r\nmissing-colon"));
    try std.testing.expectError(error.InvalidResponse, http1.parseResponseHead("HTTP/1.1 200 OK\r\nContent-Length : 4"));
    try std.testing.expectError(error.InvalidResponse, http1.parseResponseHead("HTTP/1.1 200 OK\r\nX-Test: value\x00suffix"));
}

test "wire.http1: chunked body end and decode handle extensions and trailers" {
    const body = "4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nExpires: soon\r\n\r\nextra";
    try std.testing.expectEqual(@as(?usize, body.len - "extra".len), try http1.findChunkedMessageEnd(body));

    const decoded = try http1.decodeChunkedBody(std.testing.allocator, body);
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualStrings("Wikipedia", decoded);

    var in_place = [_]u8{ '4', '\r', '\n', 'W', 'i', 'k', 'i', '\r', '\n', '0', '\r', '\n', '\r', '\n' };
    try std.testing.expectEqualStrings("Wiki", try http1.decodeChunkedBodyInPlace(&in_place));

    try std.testing.expectEqual(@as(?usize, null), try http1.findChunkedMessageEnd("4\r\nWi"));
    try std.testing.expectError(error.InvalidChunkedBody, http1.findChunkedMessageEnd("z\r\nbad\r\n"));
    try std.testing.expectError(error.InvalidChunkedBody, http1.decodeChunkedBody(std.testing.allocator, "4\r\nWikiXX"));
}

test "wire.http1: chunked framing scanner advances incrementally" {
    const body = "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
    var scanner = http1.ChunkedMessageScanner{};
    for (1..body.len) |end| {
        try std.testing.expectEqual(@as(?usize, null), try scanner.advance(body[0..end]));
    }
    try std.testing.expectEqual(@as(?usize, body.len), try scanner.advance(body));
    try std.testing.expectEqual(@as(usize, "Wikipedia".len), scanner.decoded_bytes);
}

test "wire.http1: chunked trailers enforce header syntax and total size" {
    try std.testing.expectError(error.InvalidChunkedBody, http1.findChunkedMessageEnd("0\r\nmissing-colon\r\n\r\n"));
    try std.testing.expectError(error.InvalidChunkedBody, http1.findChunkedMessageEnd("0\r\nX-Test: value\x00suffix\r\n\r\n"));

    const allocator = std.testing.allocator;
    const oversized = try allocator.alloc(u8, http1.MAX_HEADER_BYTES + "0\r\nX: \r\n".len);
    defer allocator.free(oversized);
    @memcpy(oversized[0..8], "0\r\nX: \r\n");
    @memset(oversized[8..], 'x');
    try std.testing.expectError(error.InvalidChunkedBody, http1.findChunkedMessageEnd(oversized));
}

test "wire.http1: oversized chunk size cannot overflow framing arithmetic" {
    var buffer: [2 * @sizeOf(usize) + 16]u8 = undefined;
    const body = try std.mem.print(&buffer, "{x}\r\nx\r\n", .{std.math.maxInt(usize)});
    try std.testing.expectEqual(@as(?usize, null), try http1.findChunkedMessageEnd(body));
    try std.testing.expectError(error.InvalidChunkedBody, http1.decodeChunkedBody(std.testing.allocator, body));

    const out_of_range = try std.mem.print(&buffer, "1{x}\r\nx\r\n", .{std.math.maxInt(usize)});
    try std.testing.expectError(error.InvalidChunkedBody, http1.findChunkedMessageEnd(out_of_range));
    try std.testing.expectError(error.InvalidChunkedBody, http1.decodeChunkedBody(std.testing.allocator, out_of_range));
}

test "wire.http1: chunk sizes accept only HTTP hexadecimal digits" {
    for ([_][]const u8{ "+1", "0x1", "0_1", " 1", "1 ", "\t1", "" }) |size| {
        const body = try std.testing.allocator.print("{s}\r\nx\r\n0\r\n\r\n", .{size});
        defer std.testing.allocator.free(body);
        try std.testing.expectError(error.InvalidChunkedBody, http1.findChunkedMessageEnd(body));
        try std.testing.expectError(error.InvalidChunkedBody, http1.decodeChunkedBody(std.testing.allocator, body));
    }
    const body = "01 \t;extension=value\r\nx\r\n0\r\n\r\n";
    try std.testing.expectEqual(@as(?usize, body.len), try http1.findChunkedMessageEnd(body));
    const decoded = try http1.decodeChunkedBody(std.testing.allocator, body);
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualStrings("x", decoded);
}

test "wire.http1: complete and fragmented chunk size lines obey the same limit" {
    const body = try std.testing.allocator.alloc(u8, http1.MAX_HEADER_BYTES + 1 + "\r\nx\r\n0\r\n\r\n".len);
    defer std.testing.allocator.free(body);
    @memset(body, 'a');
    @memcpy(body[0..3], "1;x");
    @memcpy(body[http1.MAX_HEADER_BYTES + 1 ..], "\r\nx\r\n0\r\n\r\n");
    try std.testing.expectError(error.InvalidChunkedBody, http1.findChunkedMessageEnd(body));
    var scanner = http1.ChunkedMessageScanner{};
    try std.testing.expectEqual(@as(?usize, null), try scanner.advance(body[0..http1.MAX_HEADER_BYTES]));
    try std.testing.expectError(error.InvalidChunkedBody, scanner.advance(body));
    try std.testing.expectError(error.InvalidChunkedBody, http1.decodeChunkedBody(std.testing.allocator, body));

    // An exact-limit line remains valid when CR and LF arrive separately.
    const suffix = "\r\nx\r\n0\r\n\r\n";
    @memcpy(body[http1.MAX_HEADER_BYTES..][0..suffix.len], suffix);
    const valid = body[0 .. body.len - 1];
    scanner = .{};
    try std.testing.expectEqual(@as(?usize, null), try scanner.advance(valid[0 .. http1.MAX_HEADER_BYTES + 1]));
    try std.testing.expectEqual(@as(?usize, valid.len), try scanner.advance(valid));
    const decoded = try http1.decodeChunkedBody(std.testing.allocator, valid);
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualStrings("x", decoded);
}
