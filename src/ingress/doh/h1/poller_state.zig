// HTTP/1.1 poller state, queues, and lifecycle operations.

const std = @import("std");
const ConnectionIndex = @import("../../../runtime/listener/connection_index.zig").Index;
const owner_mailbox = @import("../../../runtime/owner_mailbox.zig");
const compat = @import("../../../platform/compat/mod.zig");
const runtime_queue = @import("../../../runtime/queue.zig");
const runtime_threading = @import("../../../runtime/threading.zig");
const stream_handoff = @import("../stream/handoff.zig");
const queue_cleanup = @import("queue_cleanup.zig");

const StreamOwner = @import("../../../runtime/listener/stream_owner.zig").Owner;

pub fn Poller(comptime Ctx: type) type {
    return struct {
        const Self = @This();
        pub const IncomingStorage = Ctx.InQueue.Storage;
        pub const ResultStorage = Ctx.ResQueue.Storage;

        allocator: std.mem.Allocator,
        runtime: *Ctx.StreamRuntime,
        connections_index: ConnectionIndex,
        poller_id: usize,
        dispatcher: *Ctx.Dispatcher,
        listener_name: []const u8,
        wakeup: *StreamOwner,
        incoming: Ctx.InQueue,
        results: Ctx.ResQueue,
        incoming_drain: std.ArrayList(Ctx.ConnJob) = .empty,
        result_drain: std.ArrayList(Ctx.MboxEvent) = .empty,
        deferred: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "deferred_link") = .{},
        deferred_batch: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "deferred_link") = .{},
        event_backend: StreamOwner = undefined,
        all_conns: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "all_link") = .{},
        stats: Ctx.Stats = .{},
        thread: ?std.Thread = null,
        stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        stop_closed_once: bool = false,

        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            runtime: *Ctx.StreamRuntime,
            poller_id: usize,
            dispatcher: *Ctx.Dispatcher,
            listener_name: []const u8,
            incoming_storage: *IncomingStorage,
            result_storage: *ResultStorage,
        ) !void {
            self.* = .{
                .allocator = allocator,
                .runtime = runtime,
                .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
                .poller_id = poller_id,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .wakeup = undefined,
                .incoming = undefined,
                .results = undefined,
                .event_backend = undefined,
            };
            errdefer {
                self.result_drain.deinit(allocator);
                self.incoming_drain.deinit(allocator);
            }

            try self.incoming_drain.ensureTotalCapacityPrecise(allocator, compat.events.MAX_BATCH_EVENTS);
            try self.result_drain.ensureTotalCapacityPrecise(allocator, compat.events.MAX_BATCH_EVENTS);

            self.incoming = Ctx.InQueue.init(incoming_storage);
            errdefer {
                stream_handoff.drainConnectionQueue(&self.incoming);
                self.incoming.deinit();
            }

            self.event_backend = try StreamOwner.initShared(allocator, &runtime.owner_storage, &runtime.runtime_metrics.wait);
            errdefer self.event_backend.deinit();
            self.wakeup = &self.event_backend;

            self.results = try Ctx.ResQueue.initShared(result_storage, try owner_mailbox.nextIncarnation());
        }

        pub fn start(self: *Self) !void {
            self.thread = try runtime_threading.spawn(Ctx.runMain, .{self});
        }

        pub fn submitIncoming(self: *Self, job: Ctx.ConnJob) !void {
            switch (runtime_queue.pushAndWake(&self.incoming, job, self.wakeup)) {
                .queued => {},
                .full => return error.QueueFull,
            }
        }

        pub fn enqueueResult(self: *Self, event: Ctx.AsyncEvent) void {
            var receiver = event.request.receiver.?;
            event.request.receiver = null;
            defer receiver.deinit();
            // Publication permits the owner to reclaim the request immediately.
            const published = receiver.complete(event, &self.event_backend.loop) catch compat.process.terminateFailure();
            switch (published) {
                .published => |wake_error| if (wake_error != null) compat.process.terminateFailure(),
                .ignored => {
                    if (event.upstream) |u| {
                        u.op.discardOnOwner(u.completion);
                    } else {
                        var result = event.result;
                        result.deinit();
                    }
                },
            }
        }

        pub fn stop(self: *Self) void {
            self.results.requestStop(&self.event_backend.loop) catch compat.process.terminateFailure();
            self.stopping.store(true, .seq_cst);
            self.wakeup.trigger();
            if (self.thread) |t| t.join();
            self.thread = null;

            stream_handoff.drainConnectionQueue(&self.incoming);
            self.incoming.deinit();
            queue_cleanup.drainResultQueue(Ctx.MboxEvent, &self.results);
            self.results.deinit();

            self.incoming_drain.deinit(self.allocator);
            self.result_drain.deinit(self.allocator);
            self.event_backend.deinit();
        }
    };
}
