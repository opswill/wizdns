// Buffered HTTP/1 request reader.

const std = @import("std");
const adapter = @import("adapter.zig");
const request_limits = @import("../request_limits.zig");

const READ_CHUNK_BYTES: usize = 4096;

pub fn connBufferedBytes(conn: anytype) []const u8 {
    return conn.conn_buf.items[conn.conn_buf_head..];
}

pub fn connBufferedLen(conn: anytype) usize {
    return conn.conn_buf.items.len - conn.conn_buf_head;
}

pub fn connHasPendingInput(conn: anytype) bool {
    return connBufferedLen(conn) != 0 or conn.tls_session.hasPendingPlaintext();
}

fn compactConnBuf(conn: anytype) void {
    if (conn.conn_buf_head == 0) return;

    const active_len = connBufferedLen(conn);
    if (active_len == 0) {
        conn.conn_buf.items.len = 0;
        conn.conn_buf_head = 0;
        return;
    }

    @memmove(conn.conn_buf.items[0..active_len], conn.conn_buf.items[conn.conn_buf_head..]);
    conn.conn_buf.items.len = active_len;
    conn.conn_buf_head = 0;
}

fn ensureConnBufAppendCapacity(conn: anytype, min_extra: usize) !void {
    if (conn.conn_buf.unusedCapacitySlice().len < min_extra and conn.conn_buf_head != 0) {
        compactConnBuf(conn);
    }
    try conn.conn_buf.ensureUnusedCapacity(conn.allocator, min_extra);
}

pub fn consumeRequest(conn: anytype, consumed_len: usize) void {
    conn.conn_buf_head += consumed_len;
    conn.header_scan_offset = 0;
    if (conn.conn_buf_head >= conn.conn_buf.items.len) {
        conn.conn_buf.items.len = 0;
        conn.conn_buf_head = 0;
    }
}

pub fn tryReadRequestNonBlocking(conn: anytype) !?adapter.Request {
    var scan_offset = conn.header_scan_offset;
    var header_end: ?usize = null;
    while (header_end == null) {
        const buffered = connBufferedBytes(conn);
        const scan_start = if (scan_offset >= 3) scan_offset - 3 else 0;
        if (std.mem.find(u8, buffered[scan_start..], "\r\n\r\n")) |idx| {
            header_end = scan_start + idx + 4;
            break;
        }
        if (buffered.len > request_limits.MAX_HEADER_BYTES) return error.HeaderTooLarge;
        scan_offset = buffered.len;
        conn.header_scan_offset = scan_offset;

        try ensureConnBufAppendCapacity(conn, READ_CHUNK_BYTES);
        const read_buf = conn.conn_buf.unusedCapacitySlice();
        const n = try conn.tls_session.read(read_buf[0..@min(read_buf.len, READ_CHUNK_BYTES)]);
        if (n == 0) return error.EndOfStream;
        conn.conn_buf.items.len += n;
    }

    const hdr_end = header_end.?;
    if (hdr_end > request_limits.MAX_HEADER_BYTES) return error.HeaderTooLarge;
    conn.header_scan_offset = 0;
    var buffered = connBufferedBytes(conn);
    const first_crlf = std.mem.find(u8, buffered[0..hdr_end], "\r\n") orelse return error.InvalidRequestLine;
    const headers_start = first_crlf + 2;
    const headers_end = hdr_end - 2;

    var parsed_headers = try adapter.parseRequestHeaders(buffered[headers_start..headers_end]);
    const content_length = parsed_headers.content_length orelse 0;
    if (content_length > request_limits.MAX_BODY_BYTES) return error.BodyTooLarge;

    const total_len = hdr_end + content_length;
    var body_was_read = false;
    while (connBufferedLen(conn) < total_len) {
        try ensureConnBufAppendCapacity(conn, READ_CHUNK_BYTES);
        const read_buf = conn.conn_buf.unusedCapacitySlice();
        const n = try conn.tls_session.read(read_buf[0..@min(read_buf.len, READ_CHUNK_BYTES)]);
        if (n == 0) return error.BodyIncomplete;
        conn.conn_buf.items.len += n;
        body_was_read = true;
    }

    buffered = connBufferedBytes(conn);
    if (body_was_read) {
        parsed_headers = try adapter.parseRequestHeaders(buffered[headers_start..headers_end]);
    }
    const parts = adapter.split3(buffered[0..first_crlf], ' ') orelse return error.InvalidRequestLine;

    return adapter.Request{
        .method = parts[0],
        .path = parts[1],
        .version = parts[2],
        .body = buffered[hdr_end..total_len],
        .content_type = parsed_headers.content_type,
        .host_present = parsed_headers.host_present,
        .keep_alive = adapter.shouldKeepAliveParsed(parts[2], parsed_headers),
        .consumed_len = total_len,
    };
}
