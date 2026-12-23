// HTTP/1 response status and state helpers.

const response_body_mod = @import("../../../runtime/response_body.zig");

const ResponseBody = response_body_mod.ResponseBody;

pub fn requestErrorResponse(err: anyerror) struct { status: u16, body: []const u8 } {
    return switch (err) {
        error.BodyTooLarge => .{ .status = 413, .body = "payload too large" },
        error.HeaderTooLarge, error.TooManyHeaders => .{ .status = 431, .body = "request headers too large" },
        error.UnsupportedHttpVersion => .{ .status = 400, .body = "unsupported http version" },
        error.UnsupportedTransferEncoding => .{ .status = 400, .body = "unsupported transfer encoding" },
        error.UnsupportedExpectation => .{ .status = 417, .body = "unsupported expectation" },
        error.InvalidContentLength => .{ .status = 400, .body = "invalid content length" },
        else => .{ .status = 400, .body = "bad request" },
    };
}

pub fn beginResponseBody(
    conn: anytype,
    status: u16,
    reason: []const u8,
    content_type: []const u8,
    keep_alive: bool,
    body: *ResponseBody,
    deadline_ns: u64,
) !void {
    try conn.prepareResponseBody(status, reason, content_type, keep_alive, body);
    conn.wait_io = .write;
    conn.phase = .writing;
    conn.deadline_ns = deadline_ns;
}

pub fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        else => "Error",
    };
}

pub fn writeResponseNonBlocking(conn: anytype) !void {
    while (conn.response_offset < conn.response_bytes.items.len) {
        const n = try conn.tls_session.write(conn.response_bytes.items[conn.response_offset..]);
        if (n == 0) return error.BrokenPipe;
        conn.response_offset += n;
    }
}
