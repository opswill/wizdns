// Ingress doh http1 strict headers tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const adapter = ti.ingress.doh.h1_adapter;
const reader = ti.ingress.doh.h1_reader;
const response = ti.ingress.doh.h1_response;
const request_limits = ti.ingress.doh.request_limits;

const FakeTlsSession = struct {
    data: []const u8 = &.{},
    offset: usize = 0,

    pub fn read(self: *@This(), out: []u8) !usize {
        const len = @min(out.len, self.data.len - self.offset);
        @memcpy(out[0..len], self.data[self.offset .. self.offset + len]);
        self.offset += len;
        return len;
    }

    pub fn hasPendingPlaintext(self: *@This()) bool {
        return self.offset < self.data.len;
    }
};

const FakeConnection = struct {
    allocator: std.mem.Allocator,
    tls_session: FakeTlsSession,
    conn_buf: std.ArrayList(u8),
    conn_buf_head: usize = 0,
    header_scan_offset: usize = 0,
};

test "ingress.doh.http1: rejects invalid content-length" {
    try std.testing.expectError(error.InvalidContentLength, adapter.parseRequestHeaders("content-length: nope\r\n"));
}

test "ingress.doh.http1: headerless requests reach version and Host validation" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "HTTP/1.0", "HTTP/1.1" }) |version| {
        const packet = try allocator.print("GET /dns-query?dns=AA {s}\r\n\r\n", .{version});
        defer allocator.free(packet);
        var conn = FakeConnection{
            .allocator = allocator,
            .tls_session = .{ .data = packet },
            .conn_buf = .empty,
        };
        defer conn.conn_buf.deinit(allocator);

        const request = (try reader.tryReadRequestNonBlocking(&conn)).?;
        try std.testing.expectEqualStrings(version, request.version);
        try std.testing.expectEqual(packet.len, request.consumed_len);
        try std.testing.expectEqual(@as(usize, 0), request.body.len);
        try std.testing.expect(!request.host_present);
        if (std.mem.eql(u8, version, "HTTP/1.0")) {
            try adapter.validateDohRequest(request);
        } else {
            try std.testing.expectError(error.MissingHost, adapter.validateDohRequest(request));
        }
    }
}

test "ingress.doh.http1: rejects conflicting duplicate content-length" {
    try std.testing.expectError(error.InvalidContentLength, adapter.parseRequestHeaders("content-length: 4\r\ncontent-length: 5\r\n"));
    try std.testing.expectError(error.InvalidContentLength, adapter.parseRequestHeaders("content-length: 4, 5\r\n"));
    try std.testing.expectError(error.InvalidContentLength, adapter.parseRequestHeaders("content-length: +4\r\n"));
}

test "ingress.doh.http1: accepts duplicate matching content-length" {
    const headers = try adapter.parseRequestHeaders("content-length: 4, 4\r\ncontent-length: 4\r\n");
    try std.testing.expectEqual(@as(?usize, 4), headers.content_length);
}

test "ingress.doh.http1: connection close overrides HTTP/1.0 keep-alive" {
    const headers = try adapter.parseRequestHeaders("connection: keep-alive, close\r\n");
    try std.testing.expect(!adapter.shouldKeepAliveParsed("HTTP/1.0", headers));
}

test "ingress.doh.http1: rejects duplicate content-type" {
    try std.testing.expectError(error.DuplicateHeader, adapter.parseRequestHeaders(
        "content-type: application/dns-message\r\ncontent-type: application/json\r\n",
    ));
}

test "ingress.doh.http1: requires exactly one Host header for HTTP/1.1" {
    try std.testing.expectError(error.DuplicateHeader, adapter.parseRequestHeaders("host: one.example\r\nhost: two.example\r\n"));

    const without_host = adapter.Request{
        .method = "GET",
        .path = "/dns-query?dns=AA",
        .version = "HTTP/1.1",
        .body = "",
        .content_type = null,
        .host_present = false,
        .keep_alive = true,
        .consumed_len = 0,
    };
    try std.testing.expectError(error.MissingHost, adapter.validateDohRequest(without_host));

    var with_host = without_host;
    with_host.host_present = true;
    try adapter.validateDohRequest(with_host);
}

test "ingress.doh.http1: rejects any transfer encoding" {
    try std.testing.expectError(error.UnsupportedTransferEncoding, adapter.parseRequestHeaders("transfer-encoding: chunked\r\n"));
    try std.testing.expectError(error.UnsupportedTransferEncoding, adapter.parseRequestHeaders("transfer-encoding: identity\r\n"));
}

test "ingress.doh.http1: rejects unsupported expectations before reading the body" {
    try std.testing.expectError(error.UnsupportedExpectation, adapter.parseRequestHeaders("expect: 100-continue\r\n"));
}

test "ingress.doh.http1: rejects malformed header lines" {
    try std.testing.expectError(error.InvalidHeader, adapter.parseRequestHeaders("missing-colon\r\n"));
    try std.testing.expectError(error.InvalidHeader, adapter.parseRequestHeaders("Content-Length : 4\r\n"));
    try std.testing.expectError(error.InvalidHeader, adapter.parseRequestHeaders("Content\x00Length: 4\r\n"));
    try std.testing.expectError(error.InvalidHeader, adapter.parseRequestHeaders("X-Test: value\x00suffix\r\n"));
}

test "ingress.doh.http1: rejects excessive request headers" {
    const allocator = std.testing.allocator;
    var headers: std.ArrayList(u8) = .empty;
    defer headers.deinit(allocator);

    for (0..request_limits.MAX_HEADER_FIELDS + 1) |_| {
        try headers.appendSlice(allocator, "x:\r\n");
    }

    try std.testing.expectError(error.TooManyHeaders, adapter.parseRequestHeaders(headers.items));
}

test "ingress.doh.http1: maps request failures to precise HTTP status" {
    try std.testing.expectEqual(@as(u16, 431), response.requestErrorResponse(error.HeaderTooLarge).status);
    try std.testing.expectEqual(@as(u16, 431), response.requestErrorResponse(error.TooManyHeaders).status);
    try std.testing.expectEqual(@as(u16, 413), response.requestErrorResponse(error.BodyTooLarge).status);
    try std.testing.expectEqualStrings("Method Not Allowed", response.reasonPhrase(405));
    try std.testing.expectEqualStrings("Request Header Fields Too Large", response.reasonPhrase(431));
}

test "ingress.doh.http1: rejects a header block ending beyond the limit" {
    const allocator = std.testing.allocator;
    const value = try allocator.alloc(u8, request_limits.MAX_HEADER_BYTES);
    defer allocator.free(value);
    @memset(value, 'x');
    const request = try allocator.print("POST /dns-query HTTP/1.1\r\nX-Large: {s}\r\n\r\n", .{value});
    defer allocator.free(request);

    var conn = FakeConnection{
        .allocator = allocator,
        .tls_session = .{},
        .conn_buf = try std.ArrayList(u8).initCapacity(allocator, request.len),
    };
    defer conn.conn_buf.deinit(allocator);
    try conn.conn_buf.appendSlice(allocator, request);
    try std.testing.expectError(error.HeaderTooLarge, reader.tryReadRequestNonBlocking(&conn));
}

test "ingress.doh.http1: header limit excludes body read in the same batch" {
    const allocator = std.testing.allocator;
    const prefix =
        "POST /dns-query HTTP/1.1\r\n" ++
        "Content-Type: application/dns-message\r\n" ++
        "Content-Length: 200\r\n" ++
        "X-Large: ";
    const suffix = "\r\n\r\n";
    const filler = try allocator.alloc(u8, request_limits.MAX_HEADER_BYTES - prefix.len - suffix.len);
    defer allocator.free(filler);
    @memset(filler, 'x');
    const header = try allocator.print("{s}{s}{s}", .{ prefix, filler, suffix });
    defer allocator.free(header);
    try std.testing.expectEqual(request_limits.MAX_HEADER_BYTES, header.len);

    const body = try allocator.alloc(u8, 200);
    defer allocator.free(body);
    @memset(body, 'd');
    const split = header.len - 32;
    const tail = try allocator.print("{s}{s}", .{ header[split..], body });
    defer allocator.free(tail);
    var conn = FakeConnection{
        .allocator = allocator,
        .tls_session = .{ .data = tail },
        .conn_buf = try std.ArrayList(u8).initCapacity(allocator, split),
    };
    defer conn.conn_buf.deinit(allocator);
    try conn.conn_buf.appendSlice(allocator, header[0..split]);

    const request = (try reader.tryReadRequestNonBlocking(&conn)).?;
    try std.testing.expectEqualStrings(body, request.body);
}

test "ingress.doh.http1: fragmented body rebinds header slices after buffer growth" {
    const allocator = std.testing.allocator;
    const header =
        "POST /dns-query HTTP/1.1\r\n" ++
        "Content-Type: application/dns-message\r\n" ++
        "Content-Length: 4\r\n\r\n";
    var conn = FakeConnection{
        .allocator = allocator,
        .tls_session = .{ .data = "abcd" },
        .conn_buf = try std.ArrayList(u8).initCapacity(allocator, header.len),
    };
    defer conn.conn_buf.deinit(allocator);
    try conn.conn_buf.appendSlice(allocator, header);

    const request = (try reader.tryReadRequestNonBlocking(&conn)).?;
    try std.testing.expectEqualStrings("application/dns-message", request.content_type.?);
    try std.testing.expectEqualStrings("abcd", request.body);
    const buffer_start = @intFromPtr(conn.conn_buf.items.ptr);
    const content_type_ptr = @intFromPtr(request.content_type.?.ptr);
    try std.testing.expect(content_type_ptr >= buffer_start);
    try std.testing.expect(content_type_ptr < buffer_start + conn.conn_buf.items.len);
}
