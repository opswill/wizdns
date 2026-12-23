// ingress/dns_stream/vtable.zig - vtable glue for length-prefixed DNS stream listeners.

const stream_connection = @import("../../runtime/listener/stream_connection.zig");

pub fn make(comptime Ctx: type) stream_connection.StreamConnectionVTable {
    return .{
        .deinit = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) void {
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                stream_connection.destroy(conn);
            }
        }.f,
        .current_state = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) stream_connection.StreamConnectionState {
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                return Ctx.currentState(conn);
            }
        }.f,
        .drive_readable = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) !void {
                const poller: *Ctx.Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                Ctx.driveReadable(poller, conn);
            }
        }.f,
        .drive_writable = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) !void {
                const poller: *Ctx.Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                Ctx.driveWritable(poller, conn);
            }
        }.f,
        .start_close = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque, reason: stream_connection.StreamCloseReason) void {
                const poller: *Ctx.Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                Ctx.startClose(poller, conn, reason);
            }
        }.f,
        .is_fully_drained = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) bool {
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                return conn.closed.load(.acquire) and conn.query_refs.load(.acquire) == 0;
            }
        }.f,
    };
}
