// HTTP/1.1 protocol sub-poller state, queues, and lifecycle operations shared on a DoH stream thread.

const std = @import("std");
const ConnectionIndex = @import("../../../runtime/listener/connection_index.zig").Index;
const owner_mailbox = @import("../../../runtime/owner_mailbox.zig");
const compat = @import("../../../platform/compat/mod.zig");
const queue_cleanup = @import("queue_cleanup.zig");

const StreamOwner = @import("../../../runtime/listener/stream_owner.zig").Owner;

pub fn Poller(comptime Ctx: type) type {
    return struct {
        const Self = @This();
        pub const ResultStorage = Ctx.ResQueue.Storage;

        allocator: std.mem.Allocator,
        runtime: *Ctx.StreamRuntime,
        connections_index: ConnectionIndex,
        poller_id: usize,
        dispatcher: *Ctx.Dispatcher,
        listener_name: []const u8,
        wakeup: *StreamOwner,
        results: Ctx.ResQueue,
        result_drain: std.ArrayList(Ctx.MboxEvent) = .empty,
        deferred: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "deferred_link") = .{},
        deferred_batch: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "deferred_link") = .{},
        event_backend: *StreamOwner,
        all_conns: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "all_link") = .{},
        stats: Ctx.Stats = .{},

        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            runtime: *Ctx.StreamRuntime,
            poller_id: usize,
            dispatcher: *Ctx.Dispatcher,
            listener_name: []const u8,
            event_backend: *StreamOwner,
            result_storage: *ResultStorage,
        ) !void {
            var result_drain = std.ArrayList(Ctx.MboxEvent).empty;
            errdefer result_drain.deinit(allocator);
            try result_drain.ensureTotalCapacityPrecise(allocator, compat.events.MAX_BATCH_EVENTS);

            const results = try Ctx.ResQueue.initShared(result_storage, try owner_mailbox.nextIncarnation());
            self.* = .{
                .allocator = allocator,
                .runtime = runtime,
                .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
                .poller_id = poller_id,
                .dispatcher = dispatcher,
                .listener_name = listener_name,
                .wakeup = event_backend,
                .results = results,
                .result_drain = result_drain,
                .event_backend = event_backend,
            };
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

        pub fn requestStop(self: *Self) void {
            self.results.requestStop(&self.event_backend.loop) catch compat.process.terminateFailure();
        }

        pub fn deinit(self: *Self) void {
            queue_cleanup.drainResultQueue(Ctx.MboxEvent, &self.results);
            self.results.deinit();
            self.result_drain.deinit(self.allocator);
        }
    };
}
