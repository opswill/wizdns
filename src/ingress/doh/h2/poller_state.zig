// HTTP/2 DoH poller state, queues, and lifecycle operations.

const std = @import("std");
const ConnectionIndex = @import("../../../runtime/listener/connection_index.zig").Index;
const platform = @import("../../../platform/mod.zig");
const owner_mailbox = @import("../../../runtime/owner_mailbox.zig");
const runtime_queue = @import("../../../runtime/queue.zig");
const runtime_threading = @import("../../../runtime/threading.zig");

const StreamOwner = @import("../../../runtime/listener/stream_owner.zig").Owner;
const nghttp2 = platform.bindings.http2;
const stream_handoff = @import("../stream/handoff.zig");

pub fn Poller(comptime Ctx: type) type {
    return struct {
        const Self = @This();
        pub const IncomingStorage = Ctx.InQueue.Storage;
        pub const ResultStorage = Ctx.ResQueue.Storage;

        allocator: std.mem.Allocator,
        runtime: *Ctx.StreamRuntime,
        connections_index: ConnectionIndex,
        streams: *Ctx.StreamStorage,
        poller_id: usize,
        callbacks: ?*nghttp2.nghttp2_session_callbacks = null,
        max_concurrent_streams: u32 = 0,
        wakeup: *StreamOwner,
        incoming: Ctx.InQueue,
        results: Ctx.ResQueue,
        incoming_drain: std.ArrayList(Ctx.ConnJob) = .empty,
        result_drain: std.ArrayList(Ctx.MboxEvent) = .empty,
        touched_conns: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "touch_link") = .{},
        event_backend: StreamOwner = undefined,
        all_conns: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "all_link") = .{},
        closing_wait: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "closing_link") = .{},
        stats: Ctx.Stats = .{},
        thread: ?std.Thread = null,
        stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        stop_closed_once: bool = false,

        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            runtime: *Ctx.StreamRuntime,
            poller_id: usize,
            incoming_storage: *IncomingStorage,
            result_storage: *ResultStorage,
            max_concurrent_streams: u32,
            streams: *Ctx.StreamStorage,
        ) !void {
            self.* = .{
                .allocator = allocator,
                .runtime = runtime,
                .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
                .streams = streams,
                .poller_id = poller_id,
                .max_concurrent_streams = max_concurrent_streams,
                .wakeup = undefined,
                .incoming = undefined,
                .results = undefined,
                .event_backend = undefined,
            };
            errdefer {
                self.result_drain.deinit(allocator);
                self.incoming_drain.deinit(allocator);
            }

            try self.incoming_drain.ensureTotalCapacityPrecise(allocator, platform.compat.events.MAX_BATCH_EVENTS);
            try self.result_drain.ensureTotalCapacityPrecise(allocator, platform.compat.events.MAX_BATCH_EVENTS);

            self.incoming = Ctx.InQueue.init(incoming_storage);
            errdefer {
                stream_handoff.drainConnectionQueue(&self.incoming);
                self.incoming.deinit();
            }

            self.event_backend = try StreamOwner.initShared(allocator, &runtime.owner_storage, &runtime.runtime_metrics.wait);
            errdefer self.event_backend.deinit();
            self.wakeup = &self.event_backend;

            self.results = try Ctx.ResQueue.initShared(result_storage, try owner_mailbox.nextIncarnation());
            errdefer {
                self.results.requestStop(&self.event_backend.loop) catch platform.compat.process.terminateFailure();
                self.results.deinit();
            }

            if (nghttp2.nghttp2_session_callbacks_new(&self.callbacks) != 0) return error.Http2CallbackInitFailed;
            Ctx.installCallbacks(self.callbacks);
        }

        pub fn start(self: *Self) !void {
            self.thread = try runtime_threading.spawn(Ctx.runMain, .{self});
        }

        pub fn stop(self: *Self) void {
            self.results.requestStop(&self.event_backend.loop) catch platform.compat.process.terminateFailure();
            self.stopping.store(true, .seq_cst);
            self.wakeup.trigger();
            if (self.thread) |thread| thread.join();
            self.thread = null;

            stream_handoff.drainConnectionQueue(&self.incoming);
            self.incoming_drain.deinit(self.allocator);
            self.incoming.deinit();
            self.result_drain.deinit(self.allocator);
            self.results.deinit();

            self.event_backend.deinit();
            if (self.callbacks) |callbacks| nghttp2.nghttp2_session_callbacks_del(callbacks);
            self.callbacks = null;
        }

        pub fn submitIncoming(self: *Self, job: Ctx.ConnJob) !void {
            switch (runtime_queue.pushAndWake(&self.incoming, job, self.wakeup)) {
                .queued => {},
                .full => return error.QueueFull,
            }
        }
    };
}
