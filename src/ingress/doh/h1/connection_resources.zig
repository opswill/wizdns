// HTTP/1.1 DoH connection resource ownership and response preparation.

const std = @import("std");
const platform = @import("../../../platform/mod.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const stream_io = @import("../../../transport/io/stream.zig");

const compat_socket = platform.compat.socket;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn init(
            allocator: std.mem.Allocator,
            runtime: anytype,
            dispatcher: anytype,
            listener_name: []const u8,
            job: anytype,
        ) !Ctx.ConnState {
            var conn_buf = job.conn_buf;
            errdefer conn_buf.deinit(allocator);

            return .{
                .allocator = allocator,
                .runtime = runtime,
                .tls_session = job.tls_session,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .peer_addr = job.peer_addr,
                .conn_buf = conn_buf,
                .phase = .reading,
                .deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS),
            };
        }

        pub fn closeTransport(conn: anytype, graceful_shutdown: bool) void {
            if (conn.transport_closed.swap(true, .acq_rel)) return;

            if (graceful_shutdown) {
                conn.tls_session.shutdownGracefully() catch {};
            }
            conn.tls_session.deinit();
            if (conn.socket_owned) {
                compat_socket.close(conn.tls_session.socket_fd);
                conn.socket_owned = false;
            }
        }

        pub fn markClosed(conn: anytype, graceful_shutdown: bool) void {
            if (conn.closed.swap(true, .acq_rel)) return;
            closeTransport(conn, graceful_shutdown);
        }

        pub fn deinitResources(conn: anytype) void {
            conn.conn_buf.deinit(conn.allocator);
            conn.response_bytes.deinit(conn.allocator);
            while (Ctx.popHeadPendingRequest(conn)) |req| {
                req.deinit();
                conn.allocator.destroy(req);
            }
            conn.pending_requests.deinit(conn.allocator);
        }

        pub fn cleanupResponseBody(conn: anytype) void {
            conn.response_bytes.clearRetainingCapacity();
            conn.response_offset = 0;
            conn.response_body_len = 0;
        }

        /// Consumes body on success or failure; encoded bytes remain stable until cleanup.
        pub fn prepareResponseBody(
            conn: anytype,
            status: u16,
            reason: []const u8,
            content_type: []const u8,
            keep_alive: bool,
            body: *Ctx.ResponseBody,
        ) !void {
            cleanupResponseBody(conn);
            defer body.deinit();
            const body_slice = body.slice();
            var conn_val_buf: [64]u8 = undefined;
            const conn_val = try Ctx.formatConnectionHeaderValue(&conn_val_buf, keep_alive);
            var header_buf: [512]u8 = undefined;
            const header = try std.mem.print(
                &header_buf,
                "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: {s}\r\n\r\n",
                .{ status, reason, content_type, body_slice.len, conn_val },
            );
            // Encode once; TLS retries borrow the same immutable storage until completion.
            const response_len = try std.math.add(usize, header.len, body_slice.len);
            try conn.response_bytes.ensureTotalCapacity(conn.allocator, response_len);
            conn.response_bytes.appendSliceAssumeCapacity(header);
            conn.response_bytes.appendSliceAssumeCapacity(body_slice);
            conn.response_body_len = body_slice.len;
            conn.request_keep_alive = keep_alive;
        }
    };
}
