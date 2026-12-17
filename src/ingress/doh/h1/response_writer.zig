// Nonblocking HTTP/1 response writer.

pub fn writeResponseNonBlocking(conn: anytype) !bool {
    while (conn.response_offset < conn.response_bytes.items.len) {
        const n = try conn.tls_session.write(conn.response_bytes.items[conn.response_offset..]);
        if (n == 0) return error.BrokenPipe;
        conn.response_offset += n;
    }
    return true;
}
