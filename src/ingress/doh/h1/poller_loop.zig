// HTTP/1.1 poller main loop adapter.

const platform = @import("../../../platform/mod.zig");
const stream_runtime = @import("../../../runtime/listener/stream_runtime.zig");
const stream_vtable_runtime = @import("../../../runtime/listener/stream_vtable_runtime.zig");
const poller_logging = @import("poller_logging.zig");
const poller_work = @import("poller_work.zig");

pub fn run(
    comptime ConnectionState: type,
    loop: anytype,
    comptime scope: []const u8,
    comptime vtable: anytype,
    comptime batch_size: usize,
    comptime init_incoming_fn: anytype,
    comptime append_incoming_fn: anytype,
    comptime close_immediate_fn: anytype,
    comptime apply_result_fn: anytype,
    comptime drive_deferred_fn: anytype,
    comptime finalize_fn: anytype,
    comptime timeout_reason_fn: anytype,
    comptime timeout_label_fn: anytype,
    comptime close_all_fn: anytype,
    comptime drive_error_reason_fn: anytype,
) void {
    stream_runtime.runSharedPollerLoop(
        loop,
        scope,
        "HTTP/1.1",
        struct {
            fn f(poller: @TypeOf(loop)) void {
                poller_work.processIncoming(
                    poller,
                    batch_size,
                    init_incoming_fn,
                    append_incoming_fn,
                    close_immediate_fn,
                );
                poller_work.processResults(
                    poller,
                    batch_size,
                    apply_result_fn,
                    finalize_fn,
                );
                poller_work.processDeferred(
                    poller,
                    batch_size,
                    drive_deferred_fn,
                    finalize_fn,
                );
                stream_vtable_runtime.expireVTableDeadlines(ConnectionState, poller, scope, "HTTP/1.1", vtable, @ptrCast(poller), platform.compat.time.monotonicNs(), timeout_reason_fn, timeout_label_fn);
            }
        }.f,
        struct {
            fn f(poller: @TypeOf(loop)) void {
                if (poller.stopping.load(.seq_cst) and !poller.stop_closed_once) {
                    close_all_fn(poller);
                    poller.stop_closed_once = true;
                }
            }
        }.f,
        struct {
            fn f(poller: @TypeOf(loop)) bool {
                return poller.stopping.load(.seq_cst) and poller.all_conns.len == 0 and poller.incoming.len() == 0 and poller.results.state().live == 0 and poller.deferred.len == 0;
            }
        }.f,
        struct {
            fn f(poller: @TypeOf(loop), _: u64) i32 {
                if (poller.incoming.len() != 0) return 0;
                if (poller.results.hasPending()) return 0;
                if (poller.deferred.len != 0) return 0;
                return -1;
            }
        }.f,
        struct {
            fn f(poller: @TypeOf(loop)) void {
                stream_vtable_runtime.handleAllVTablePollEvents(ConnectionState, poller, scope, "HTTP/1.1", vtable, @ptrCast(poller), drive_error_reason_fn);
            }
        }.f,
        struct {
            fn f(poller: @TypeOf(loop)) void {
                close_all_fn(poller);
                poller_work.processResults(
                    poller,
                    batch_size,
                    apply_result_fn,
                    finalize_fn,
                );
                poller_logging.logPollerStats(poller);
            }
        }.f,
    ) catch platform.compat.process.terminateFailure();
}
