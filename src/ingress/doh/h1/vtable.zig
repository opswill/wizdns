// HTTP/1.1 stream runtime vtable adapter.

const stream_connection = @import("../../../runtime/listener/stream_connection.zig");
const state_mod = @import("state.zig");

pub fn make(
    comptime ConnectionState: type,
    comptime Poller: type,
    comptime reading_poll_interest_fn: anytype,
    comptime drive_readable_fn: anytype,
    comptime drive_writable_fn: anytype,
    comptime start_close_fn: anytype,
) stream_connection.StreamConnectionVTable {
    return .{
        .deinit = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) void {
                const conn: *ConnectionState = @ptrCast(@alignCast(conn_ptr));
                stream_connection.destroy(conn);
            }
        }.f,
        .current_state = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) stream_connection.StreamConnectionState {
                const conn: *ConnectionState = @ptrCast(@alignCast(conn_ptr));
                return .{
                    .socket_fd = conn.tls_session.socket_fd,
                    .peer_addr = conn.peer_addr,
                    .interest = switch (conn.phase) {
                        .reading => reading_poll_interest_fn(conn),
                        .writing => state_mod.tlsIoPollInterest(.write, conn.wait_io),
                    },
                    .deadline_ns = conn.deadline_ns,
                    .closed = conn.closed.load(.acquire),
                };
            }
        }.f,
        .drive_readable = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) !void {
                const loop: *Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *ConnectionState = @ptrCast(@alignCast(conn_ptr));
                drive_readable_fn(loop, conn);
            }
        }.f,
        .drive_writable = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) !void {
                const loop: *Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *ConnectionState = @ptrCast(@alignCast(conn_ptr));
                drive_writable_fn(loop, conn);
            }
        }.f,
        .start_close = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque, reason: stream_connection.StreamCloseReason) void {
                const loop: *Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *ConnectionState = @ptrCast(@alignCast(conn_ptr));
                start_close_fn(loop, conn, reason);
            }
        }.f,
        .is_fully_drained = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) bool {
                const conn: *ConnectionState = @ptrCast(@alignCast(conn_ptr));
                return conn.closed.load(.acquire) and conn.query_refs.load(.acquire) == 0;
            }
        }.f,
    };
}
