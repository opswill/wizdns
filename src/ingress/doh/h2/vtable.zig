// HTTP/2 stream runtime vtable glue.

const stream_connection = @import("../../../runtime/listener/stream_connection.zig");

pub fn make(comptime Ctx: type) stream_connection.StreamConnectionVTable {
    return .{
        .deinit = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) void {
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                Ctx.deinitConnection(conn);
            }
        }.f,
        .current_state = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) stream_connection.StreamConnectionState {
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                return Ctx.currentState(conn);
            }
        }.f,
        .drive_readable = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) anyerror!void {
                const loop: *Ctx.Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                try Ctx.driveReadable(loop, conn);
            }
        }.f,
        .drive_writable = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) anyerror!void {
                const loop: *Ctx.Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                try Ctx.driveWritable(loop, conn);
            }
        }.f,
        .start_close = struct {
            fn f(ctx_ptr: *anyopaque, conn_ptr: *anyopaque, reason: stream_connection.StreamCloseReason) void {
                const loop: *Ctx.Poller = @ptrCast(@alignCast(ctx_ptr));
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                Ctx.startClose(loop, conn, reason);
            }
        }.f,
        .is_fully_drained = struct {
            fn f(_: *anyopaque, conn_ptr: *anyopaque) bool {
                const conn: *Ctx.Conn = @ptrCast(@alignCast(conn_ptr));
                return Ctx.isFullyDrained(conn);
            }
        }.f,
    };
}
