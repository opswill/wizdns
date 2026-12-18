// HTTP/2 DoH connection readable/writable drive helpers.

const platform = @import("../../../platform/mod.zig");
const nghttp2 = platform.bindings.http2;
const policy_mod = @import("policy.zig");

const MAX_READ_STEPS_PER_EVENT: usize = 32;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn maybeCloseConnection(loop: anytype, conn: anytype) bool {
            if (conn.closed.load(.acquire)) return true;

            if (conn.peer_closed and !conn.hasPendingSend() and !conn.hasPendingWork()) {
                Ctx.closeConnection(loop, conn, .peer_eof, "对端关闭 HTTP/2 连接");
                return true;
            }
            return false;
        }

        pub fn driveBufferedPlaintext(loop: anytype, conn: anytype, initial_data: []const u8) !void {
            if (initial_data.len != 0) {
                const received = nghttp2.nghttp2_session_mem_recv2(conn.session, initial_data.ptr, initial_data.len);
                if (received < 0) return error.Http2RecvFailed;
                try Ctx.flushSendNonBlocking(&conn.tls_session, conn.allocator, &conn.pending_send, &conn.pending_send_off, &conn.pending_send_wait, conn.session);
            }
            while (!conn.closed.load(.acquire) and conn.tls_session.hasPendingPlaintext()) {
                try driveReadable(loop, conn);
                if (!loop.connections_index.contains(conn)) return;
            }
        }

        pub fn driveReadable(loop: anytype, conn: anytype) !void {
            var buf: [policy_mod.READ_BUFFER_BYTES]u8 = undefined;
            var steps: usize = 0;
            while (steps < MAX_READ_STEPS_PER_EVENT) : (steps += 1) {
                const n = conn.tls_session.read(&buf) catch |err| switch (err) {
                    error.WouldBlockRead => {
                        conn.read_wait_io = .read;
                        return;
                    },
                    error.WouldBlockWrite => {
                        conn.read_wait_io = .write;
                        return;
                    },
                    else => return err,
                };

                if (n == 0) {
                    conn.read_wait_io = .none;
                    conn.peer_closed = true;
                    _ = maybeCloseConnection(loop, conn);
                    return;
                }

                conn.read_wait_io = .none;
                const r = nghttp2.nghttp2_session_mem_recv2(conn.session, buf[0..n].ptr, n);
                if (r < 0) return error.Http2RecvFailed;
                conn.refreshIdleDeadline();
                try Ctx.flushSendNonBlocking(&conn.tls_session, conn.allocator, &conn.pending_send, &conn.pending_send_off, &conn.pending_send_wait, conn.session);
                if (maybeCloseConnection(loop, conn)) return;
            }
            if (!conn.closed.load(.acquire)) {
                if (@hasDecl(Ctx, "requestWork")) try Ctx.requestWork(loop, conn);
            }
        }

        pub fn driveWritable(loop: anytype, conn: anytype) !void {
            if (conn.read_wait_io == .write) {
                try driveReadable(loop, conn);
                if (!loop.connections_index.contains(conn) or conn.closed.load(.acquire)) return;
            }
            try Ctx.flushSendNonBlocking(&conn.tls_session, conn.allocator, &conn.pending_send, &conn.pending_send_off, &conn.pending_send_wait, conn.session);
            _ = maybeCloseConnection(loop, conn);
        }
    };
}
