// HTTP/1.1 request/response helpers for DoH/1.

const std = @import("std");
const http1_wire = @import("../../../../wire/http1.zig");
const dns_framing = @import("../../../../wire/dns/mod.zig").framing;

pub const ResponseBodyMode = enum {
    none,
    content_length,
    chunked,
    close_delimited,
};

pub fn parseResponseHead(req: anytype) !void {
    const header_blob = req.response_data.items[0 .. req.header_len - 4];
    const head = try http1_wire.parseResponseHead(header_blob);
    req.status_code = head.status_code;
    const headers = head.headers;

    req.connection_close = http1_wire.hasHeaderToken(headers, "connection", "close");
    if ((req.status_code >= 100 and req.status_code < 200) or req.status_code == 204 or req.status_code == 304) {
        req.body_mode = .none;
        req.body_len = 0;
        if (req.status_code == 101) req.connection_close = true;
        return;
    }
    if (try http1_wire.usesChunkedTransferEncoding(headers)) {
        req.body_mode = .chunked;
        req.body_len = 0;
        return;
    }
    if (try http1_wire.parseContentLength(headers)) |body_len| {
        req.body_mode = .content_length;
        if (body_len > dns_framing.MAX_PAYLOAD_BYTES) return error.PayloadTooLarge;
        req.body_len = body_len;
        return;
    }
    req.body_mode = .close_delimited;
    req.connection_close = true;
    req.body_len = 0;
}

pub fn advanceResponseBody(req: anytype, body: []const u8) !bool {
    switch (req.body_mode) {
        .none => {
            if (body.len != 0) return error.InvalidResponse;
            return true;
        },
        .content_length => {
            if (body.len < req.body_len) return false;
            if (body.len > req.body_len) return error.InvalidResponse;
            return true;
        },
        .chunked => {
            const encoded_len = try req.chunked_scanner.advance(body);
            if (req.chunked_scanner.decoded_bytes > dns_framing.MAX_PAYLOAD_BYTES or
                body.len > dns_framing.MAX_PAYLOAD_BYTES + 2 * http1_wire.MAX_HEADER_BYTES)
            {
                return error.PayloadTooLarge;
            }
            const complete_len = encoded_len orelse return false;
            if (body.len != complete_len) return error.InvalidResponse;
            req.body_len = complete_len;
            return true;
        },
        .close_delimited => return false,
    }
}

pub fn materializeDnsBody(allocator: std.mem.Allocator, req: anytype) ![]u8 {
    if (req.header_len > req.response_data.items.len) return error.InvalidResponse;
    const body = req.response_data.items[req.header_len..];
    const dns_body = try switch (req.body_mode) {
        .none => allocator.alloc(u8, 0),
        .content_length => allocator.dupe(u8, body[0..@min(body.len, req.body_len)]),
        .chunked => http1_wire.decodeChunkedBody(allocator, body[0..@min(body.len, req.body_len)]),
        .close_delimited => allocator.dupe(u8, body),
    };
    errdefer allocator.free(dns_body);
    if (dns_body.len > dns_framing.MAX_PAYLOAD_BYTES) return error.PayloadTooLarge;
    return dns_body;
}
