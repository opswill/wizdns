// Shared poller state for length-prefixed TCP and TLS stream DNS listeners.

const std = @import("std");
const ConnectionIndex = @import("../../runtime/listener/connection_index.zig").Index;
const owner_mailbox = @import("../../runtime/owner_mailbox.zig");
const compat = @import("../../platform/compat/mod.zig");
const runtime_queue = @import("../../runtime/queue.zig");
const runtime_threading = @import("../../runtime/threading.zig");
const stream_acceptor = @import("../../runtime/listener/stream_acceptor.zig");
const stream_poller = @import("../../runtime/listener/stream_poller.zig");

const stream_runtime = @import("../../runtime/listener/stream_runtime.zig");
const stream_vtable = @import("../../runtime/listener/stream_vtable_runtime.zig");
const stream_connection = @import("../../runtime/listener/stream_connection.zig");
const stream_stats = @import("../../runtime/listener/stream_stats.zig");
const StreamOwner = @import("../../runtime/listener/stream_owner.zig").Owner;

pub fn Poller(comptime Ctx: type) type {
    return struct {
        const Self = @This();
        pub const IncomingStorage = Ctx.InQueue.Storage;
        pub const ResultStorage = Ctx.ResQueue.Storage;
        pub const TlsCtx = if (Ctx.has_tls_ctx) *Ctx.TLSContext else void;

        allocator: std.mem.Allocator,
        runtime: *Ctx.StreamRuntime,
        connections_index: ConnectionIndex,
        poller_id: usize,
        dispatcher: *Ctx.Dispatcher,
        listener_name: []const u8,
        tls_ctx: TlsCtx,
        wakeup: *StreamOwner,
        incoming: Ctx.InQueue,
        results: Ctx.ResQueue,
        incoming_drain: std.ArrayList(stream_acceptor.AcceptedConnectionJob) = .empty,
        result_drain: std.ArrayList(Ctx.MboxEvent) = .empty,
        event_backend: StreamOwner = undefined,
        all_conns: @import("../../runtime/intrusive_list.zig").List(Ctx.Conn, "all_link") = .{},
        stats: Ctx.Stats = .{},
        thread: ?std.Thread = null,
        stopping: std.atomic.Value(bool) = .init(false),
        stop_closed_once: bool = false,

        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            runtime: *Ctx.StreamRuntime,
            poller_id: usize,
            dispatcher: *Ctx.Dispatcher,
            listener_name: []const u8,
            tls_ctx: TlsCtx,
            incoming_storage: *IncomingStorage,
            result_storage: *ResultStorage,
        ) !void {
            var incoming = Ctx.InQueue.init(incoming_storage);
            errdefer incoming.deinit();

            var event_backend = try StreamOwner.initShared(allocator, &runtime.owner_storage, &runtime.runtime_metrics.wait);
            errdefer event_backend.deinit();

            var results = try Ctx.ResQueue.initShared(result_storage, try owner_mailbox.nextIncarnation());
            errdefer {
                results.requestStop(&event_backend.loop) catch compat.process.terminateFailure();
                results.deinit();
            }

            var incoming_drain = std.ArrayList(stream_acceptor.AcceptedConnectionJob).empty;
            errdefer incoming_drain.deinit(allocator);
            try incoming_drain.ensureTotalCapacityPrecise(allocator, compat.events.MAX_BATCH_EVENTS);

            var result_drain = std.ArrayList(Ctx.MboxEvent).empty;
            errdefer result_drain.deinit(allocator);
            try result_drain.ensureTotalCapacityPrecise(allocator, compat.events.MAX_BATCH_EVENTS);

            self.* = .{
                .allocator = allocator,
                .runtime = runtime,
                .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
                .poller_id = poller_id,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .tls_ctx = tls_ctx,
                .wakeup = undefined,
                .incoming = incoming,
                .results = results,
                .incoming_drain = incoming_drain,
                .result_drain = result_drain,
                .event_backend = event_backend,
            };
            self.wakeup = &self.event_backend;
        }

        pub fn start(self: *Self) !void {
            self.thread = try runtime_threading.spawn(runMain, .{self});
        }

        pub fn stop(self: *Self) void {
            self.results.requestStop(&self.event_backend.loop) catch compat.process.terminateFailure();
            stream_poller.stopPoller(self, stream_acceptor.drainAcceptedQueue);
        }

        fn runMain(self: *Self) void {
            stream_runtime.runSharedPollerLoop(self, Ctx.scope, Ctx.protocol, processQueues, closeOnStop, drained, timeout, handleEvents, finish) catch compat.process.terminateFailure();
        }

        fn processQueues(self: *Self) void {
            stream_acceptor.processIncomingAccepted(self, &self.incoming, &self.incoming_drain, Ctx.initIncoming, Ctx.appendIncoming, stream_connection.destroy);
            Ctx.QueryFlow.processReadyResults(self);
            stream_vtable.expireVTableDeadlines(Ctx.Conn, self, Ctx.scope, Ctx.protocol, Ctx.vtable, self, compat.time.monotonicNs(), timeoutReason, Ctx.timeoutLabel);
        }

        fn timeoutReason(_: *Ctx.Conn) stream_connection.StreamCloseReason {
            return .timeout;
        }

        fn closeOnStop(self: *Self) void {
            if (!stream_acceptor.beginShutdown(self)) return;
            self.results.requestStop(&self.event_backend.loop) catch compat.process.terminateFailure();
            self.closeAll();
        }

        fn closeAll(self: *Self) void {
            stream_vtable.closeAllOpenVTableConnections(Ctx.Conn, self, Ctx.scope, Ctx.protocol, Ctx.vtable, self, .stopping, "listener stopping");
        }

        fn drained(self: *Self) bool {
            return self.stopping.load(.seq_cst) and self.all_conns.len == 0 and self.incoming.len() == 0 and self.results.state().live == 0;
        }

        fn timeout(self: *Self, _: u64) i32 {
            return if (self.incoming.len() != 0 or self.results.hasPending()) 0 else -1;
        }

        fn handleEvents(self: *Self) void {
            stream_vtable.handleAllVTablePollEvents(Ctx.Conn, self, Ctx.scope, Ctx.protocol, Ctx.vtable, self, driveErrorReason);
        }

        fn driveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
            return if (err == error.EndOfStream) .peer_eof else .internal_error;
        }

        fn finish(self: *Self) void {
            self.closeAll();
            Ctx.QueryFlow.processReadyResults(self);
            stream_stats.logStreamPollerStats(Ctx.scope, Ctx.protocol, self.poller_id, &self.stats);
        }

        pub fn submitIncoming(self: *Self, job: stream_acceptor.AcceptedConnectionJob) !void {
            switch (runtime_queue.pushAndWake(&self.incoming, job, self.wakeup)) {
                .queued => {},
                .full => return error.QueueFull,
            }
        }

        pub fn enqueueResult(self: *Self, event: Ctx.AsyncEvent) void {
            var receiver = event.conn.receiver.?;
            event.conn.receiver = null;
            defer receiver.deinit();
            // Publishing permits the owner to reclaim the connection immediately.
            const published = receiver.complete(event, &self.event_backend.loop) catch compat.process.terminateFailure();
            switch (published) {
                .published => |wake_error| if (wake_error != null) compat.process.terminateFailure(),
                .ignored => {
                    var completion = event.completion;
                    completion.deinit();
                },
            }
        }
    };
}
