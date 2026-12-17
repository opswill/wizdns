// DoT connection resource ownership helpers.

const std = @import("std");
const platform = @import("../../platform/mod.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const stream_io = @import("../../transport/io/stream.zig");

const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn init(
            allocator: std.mem.Allocator,
            poller: anytype,
            dispatcher: anytype,
            listener_name: []const u8,
            tls_ctx: anytype,
            sock: compat_socket.socket_t,
            peer_addr: dns_resolve.Address,
        ) !*Ctx.Conn {
            const conn = try allocator.create(Ctx.Conn);
            errdefer allocator.destroy(conn);

            const tls_session = try Ctx.TLSSession.init(tls_ctx, sock, null);
            errdefer {
                var tmp = tls_session;
                tmp.deinit();
            }

            conn.* = .{
                .io = poller.io,
                .allocator = allocator,
                .poller = poller,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .tls_session = tls_session,
                .peer_addr = peer_addr,
                .deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_HANDSHAKE_TIMEOUT_MS),
            };
            return conn;
        }

        pub fn socketFd(conn: *const Ctx.Conn) compat_socket.socket_t {
            return conn.tls_session.socket_fd;
        }

        pub fn deinitResources(conn: *Ctx.Conn) void {
            if (conn.query_buf) |buf| {
                conn.allocator.free(buf);
                conn.query_buf = null;
            }
            conn.operation.deinit();
            cleanupResponse(conn);
            closeTransport(conn);
            if (conn.socket_owned) {
                compat_socket.close(conn.tls_session.socket_fd);
                conn.socket_owned = false;
            }
        }

        pub fn closeTransport(conn: *Ctx.Conn) void {
            if (conn.handshake_done) {
                conn.tls_session.shutdownGracefully() catch {};
            }
            conn.tls_session.deinit();
        }

        pub fn cleanupResponse(conn: *Ctx.Conn) void {
            conn.response_body_owner.deinit();
            conn.response_body = &[_]u8{};
            conn.response_body_off = 0;
            conn.response_prefix_off = 0;
        }

        pub fn setReadInterest(conn: *Ctx.Conn) void {
            conn.wait_write = false;
        }

        pub fn setWriteInterest(conn: *Ctx.Conn) void {
            conn.wait_write = true;
        }
    };
}
