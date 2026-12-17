// HTTP/2 poller main loop adapter.

const platform = @import("../../../platform/mod.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const stream_runtime = @import("../../../runtime/listener/stream_runtime.zig");
const stream_vtable_runtime = @import("../../../runtime/listener/stream_vtable_runtime.zig");

pub fn run(
    comptime ConnectionState: type,
    poller: anytype,
    comptime scope: []const u8,
    comptime vtable: anytype,
    comptime process_incoming_fn: anytype,
    comptime process_results_fn: anytype,
    comptime process_closing_fn: anytype,
    comptime timeout_reason_fn: anytype,
    comptime timeout_label_fn: anytype,
    comptime drive_error_reason_fn: anytype,
) void {
    stream_runtime.runSharedPollerLoop(
        poller,
        scope,
        "HTTP/2",
        struct {
            fn f(loop: @TypeOf(poller)) void {
                process_incoming_fn(loop);
                process_results_fn(loop);
                process_closing_fn(loop);
                stream_vtable_runtime.expireVTableDeadlines(ConnectionState, loop, scope, "HTTP/2", vtable, @ptrCast(loop), platform.compat.time.monotonicNs(), timeout_reason_fn, timeout_label_fn);
            }
        }.f,
        struct {
            fn f(loop: @TypeOf(poller)) void {
                if (loop.stopping.load(.seq_cst) and !loop.stop_closed_once) {
                    stream_vtable_runtime.closeAllOpenVTableConnections(ConnectionState, loop, scope, "HTTP/2", vtable, @ptrCast(loop), .stopping, "listener stopping");
                    loop.stop_closed_once = true;
                }
                process_results_fn(loop);
                process_closing_fn(loop);
            }
        }.f,
        struct {
            fn f(loop: @TypeOf(poller)) bool {
                return loop.stopping.load(.seq_cst) and loop.all_conns.len == 0 and loop.incoming.len() == 0 and loop.results.state().live == 0;
            }
        }.f,
        struct {
            fn f(loop: @TypeOf(poller), _: u64) i32 {
                if (loop.incoming.len() != 0 or loop.results.hasPending()) return 0;
                return -1;
            }
        }.f,
        struct {
            fn f(loop: @TypeOf(poller)) void {
                stream_vtable_runtime.handleAllVTablePollEvents(ConnectionState, loop, scope, "HTTP/2", vtable, @ptrCast(loop), drive_error_reason_fn);
            }
        }.f,
        struct {
            fn f(loop: @TypeOf(poller)) void {
                stream_vtable_runtime.closeAllOpenVTableConnections(ConnectionState, loop, scope, "HTTP/2", vtable, @ptrCast(loop), .stopping, "listener stopping");
                runtime_common.stream_stats.logStreamPollerStats(scope, "HTTP/2", loop.poller_id, &loop.stats.base);
            }
        }.f,
    ) catch platform.compat.process.terminateFailure();
}
