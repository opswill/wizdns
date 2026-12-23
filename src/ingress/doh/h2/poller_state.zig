// HTTP/2 DoH protocol sub-poller state, queues, and lifecycle operations shared on a DoH stream thread.

const std = @import("std");
const ConnectionIndex = @import("../../../runtime/listener/connection_index.zig").Index;
const platform = @import("../../../platform/mod.zig");
const owner_mailbox = @import("../../../runtime/owner_mailbox.zig");

const StreamOwner = @import("../../../runtime/listener/stream_owner.zig").Owner;
const nghttp2 = platform.bindings.http2;

pub fn Poller(comptime Ctx: type) type {
    return struct {
        const Self = @This();
        pub const ResultStorage = Ctx.ResQueue.Storage;

        allocator: std.mem.Allocator,
        runtime: *Ctx.StreamRuntime,
        connections_index: ConnectionIndex,
        streams: *Ctx.StreamStorage,
        poller_id: usize,
        callbacks: ?*nghttp2.nghttp2_session_callbacks = null,
        max_concurrent_streams: u32 = 0,
        wakeup: *StreamOwner,
        results: Ctx.ResQueue,
        result_drain: std.ArrayList(Ctx.MboxEvent) = .empty,
        touched_conns: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "touch_link") = .{},
        event_backend: *StreamOwner,
        all_conns: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "all_link") = .{},
        closing_wait: @import("../../../runtime/intrusive_list.zig").List(Ctx.ConnState, "closing_link") = .{},
        stats: Ctx.Stats = .{},

        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            runtime: *Ctx.StreamRuntime,
            poller_id: usize,
            event_backend: *StreamOwner,
            result_storage: *ResultStorage,
            max_concurrent_streams: u32,
            streams: *Ctx.StreamStorage,
        ) !void {
            var result_drain = std.ArrayList(Ctx.MboxEvent).empty;
            errdefer result_drain.deinit(allocator);
            try result_drain.ensureTotalCapacityPrecise(allocator, platform.compat.events.MAX_BATCH_EVENTS);

            var results = try Ctx.ResQueue.initShared(result_storage, try owner_mailbox.nextIncarnation());
            errdefer {
                results.requestStop(&event_backend.loop) catch platform.compat.process.terminateFailure();
                results.deinit();
            }

            var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
            if (nghttp2.nghttp2_session_callbacks_new(&callbacks) != 0) return error.Http2CallbackInitFailed;
            nghttp2.nghttp2_session_callbacks_set_rand_callback(callbacks, randCallback);
            Ctx.installCallbacks(callbacks);

            self.* = .{
                .allocator = allocator,
                .runtime = runtime,
                .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
                .streams = streams,
                .poller_id = poller_id,
                .callbacks = callbacks,
                .max_concurrent_streams = max_concurrent_streams,
                .wakeup = event_backend,
                .results = results,
                .result_drain = result_drain,
                .event_backend = event_backend,
            };
        }

        pub fn requestStop(self: *Self) void {
            self.results.requestStop(&self.event_backend.loop) catch platform.compat.process.terminateFailure();
        }

        pub fn deinit(self: *Self) void {
            self.result_drain.deinit(self.allocator);
            self.results.deinit();
            if (self.callbacks) |callbacks| nghttp2.nghttp2_session_callbacks_del(callbacks);
            self.callbacks = null;
        }

        fn randCallback(dest: [*c]u8, destlen: usize) callconv(.c) void {
            platform.compat.random.bytes(dest[0..destlen]);
        }
    };
}
