// Listener-wide QUIC stream records stay bounded through skew, payload cleanup, protocol borrowing and concurrent owners.
const std = @import("std");
const wizdns = @import("wizdns");
const ti = wizdns.internals;
const slots = ti.runtime.listener.quic_streams;
const Doq = ti.ingress.doq.stream.StreamState;
const H3 = ti.ingress.doh.h3_stream_state.StreamState;
const ResponseBody = wizdns.runtime.response_body.ResponseBody;

fn skew(comptime State: type) !void {
    const capacity = 257;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try slots.Storage(State).init(failing.allocator(), capacity);
    defer storage.deinit();
    {
        var owners: [8]slots.Index(State) = undefined;
        var tokens: [8]u8 = @splat(0);
        for (&owners) |*owner| owner.* = .init(&storage);
        defer for (&owners) |*owner| owner.deinit();
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        var records: [capacity]*State = undefined;
        for (&records, 0..) |*record, index| record.* = try owners[0].acquire(&tokens[0], @intCast(index * 4));
        try std.testing.expectEqual(capacity, storage.snapshot().used);
        try std.testing.expectError(error.CapacityExceeded, owners[7].acquire(&tokens[7], 0));
        try std.testing.expectEqual(1, storage.snapshot().rejected);
        try std.testing.expect((try owners[0].acquire(&tokens[0], 4)) == records[1]);
        try std.testing.expectEqual(capacity, storage.snapshot().used);
        for (&owners, 0..) |*owner, index| {
            if (index != 0) try std.testing.expect(owner.get(4) == null);
        }
        for ([_]usize{ 0, 128, 256 }, 1..) |index, destination| {
            const record = owners[0].remove(@intCast(index * 4)).?;
            try std.testing.expect(record == records[index]);
            storage.release(record);
            try std.testing.expect(owners[0].get(@intCast(index * 4)) == null);
            const replacement = try owners[destination].acquire(&tokens[destination], 4);
            try std.testing.expect(replacement == record);
            try std.testing.expect(replacement.conn == @as(*anyopaque, &tokens[destination]));
            try std.testing.expect(owners[0].get(4).? != replacement);
        }
        var count: usize = 0;
        for (&owners, 0..) |*owner, index| {
            var it = owner.iterator();
            while (it.next()) |record| {
                try std.testing.expect(owner.get(record.stream_id).? == record);
                try std.testing.expect(record.conn == @as(*anyopaque, &tokens[index]));
                count += 1;
            }
        }
        try std.testing.expectEqual(capacity, count);
        try std.testing.expectEqual(capacity, storage.snapshot().used);
    }
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "QUIC stream storage: a skewed connection uses the whole pool and transfers stable slots across indices" {
    inline for (.{ Doq, H3 }) |State| try skew(State);
}

fn prepare(comptime State: type, a: std.mem.Allocator) !void {
    var storage = try slots.Storage(State).init(a, 17);
    defer storage.deinit();
    var index = slots.Index(State).init(&storage);
    defer index.deinit();
    var token: u8 = 0;
    _ = try index.acquire(&token, 0);
}

fn prepareDoq(a: std.mem.Allocator) !void {
    try prepare(Doq, a);
}
fn prepareH3(a: std.mem.Allocator) !void {
    try prepare(H3, a);
}

test "QUIC stream storage: preparation rolls back every allocation and rejects empty storage" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, prepareDoq, .{});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, prepareH3, .{});
    try std.testing.expectError(error.InvalidCapacity, slots.Storage(Doq).init(std.testing.allocator, 0));
    try std.testing.expectError(error.InvalidCapacity, slots.Storage(H3).init(std.testing.allocator, 0));
}

test "QUIC stream storage: HTTP request and response payloads are released before a slot is reused" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const a = failing.allocator();
    var storage = try slots.Storage(H3).init(a, 1);
    defer storage.deinit();
    var index = slots.Index(H3).init(&storage);
    defer index.deinit();
    const prepared_bytes = failing.allocated_bytes - failing.freed_bytes;
    const state = try index.acquire(&index, 0);
    try state.applyHeader(":method", "POST");
    try state.applyHeader(":path", "/other-dns-path");
    try state.applyHeader("content-type", "text/plain");
    var payload: [1024]u8 = @splat('x');
    try state.appendBody(&payload);
    const Cancel = struct {
        storage: *slots.Storage(H3),
        observed_used: usize = 0,
        fn cancel(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.observed_used = self.storage.snapshot().used;
        }
        fn retain(_: *anyopaque) void {}
        fn drop(_: *anyopaque) void {}
    };
    var canceled: Cancel = .{ .storage = &storage };
    const flag = try state.ensureCancelFlag();
    flag.attachCancel(&canceled, Cancel.cancel, Cancel.retain, Cancel.drop);
    try ti.ingress.doh.h3_response.setTextResponse(state, "response");
    try std.testing.expectEqualStrings("8", state.respContentLength());
    try std.testing.expect(failing.allocated_bytes - failing.freed_bytes > prepared_bytes);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    storage.release(index.remove(0).?);
    try std.testing.expectEqual(1, canceled.observed_used);
    try std.testing.expectEqual(prepared_bytes, failing.allocated_bytes - failing.freed_bytes);
    const reused = try index.acquire(&index, 4);
    try std.testing.expect(reused == state);
    try std.testing.expect(reused.pathSlice() == null and reused.contentTypeSlice() == null);
    try std.testing.expect(reused.cancel_requested == null and reused.resp_body == .empty);
    try std.testing.expectEqual(0, reused.bodySlice().len);
    try std.testing.expect(!reused.processing and reused.respContentLength().len == 0);
    try std.testing.expect(!failing.has_induced_failure);
}

test "QUIC stream storage: response ACK releases bytes while the protocol stream keeps its slot until close" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const a = failing.allocator();
    var storage = try slots.Storage(Doq).init(a, 1);
    defer storage.deinit();
    var source = slots.Index(Doq).init(&storage);
    defer source.deinit();
    var target = slots.Index(Doq).init(&storage);
    defer target.deinit();
    const state = try source.acquire(&source, 0);
    var body = ResponseBody.allocatorOwned(a, try a.dupe(u8, "answer"));
    defer body.deinit();
    try state.setResponseBody(&body);
    const total = state.out_prefix_len + state.out_body.slice().len;
    state.out_off = total;
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try std.testing.expect(state.acknowledgeResponse(0, 1));
    try std.testing.expect(state.out_body != .empty);
    try std.testing.expectError(error.CapacityExceeded, target.acquire(&target, 0));
    try std.testing.expect(state.acknowledgeResponse(1, total - 1));
    try std.testing.expect(state.out_body == .empty);
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectError(error.CapacityExceeded, target.acquire(&target, 0));
    storage.release(source.remove(0).?);
    const next = try target.acquire(&target, 0);
    try std.testing.expect(next == state);
    try std.testing.expect(next.conn == @as(*anyopaque, &target) and !next.out_ready);
    try std.testing.expect(!failing.has_induced_failure);
}

fn concurrent(comptime State: type) !void {
    const Worker = struct {
        storage: *slots.Storage(State),
        start: *std.Io.Event,
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            self.work() catch |err| {
                self.failure = err;
            };
        }
        fn work(self: *@This()) !void {
            var index = slots.Index(State).init(self.storage);
            defer index.deinit();
            for (0..500) |turn| {
                const id: i64 = @intCast(turn * 4);
                const state = try index.acquire(self, id);
                try std.testing.expect(index.get(id).? == state and state.conn == @as(*anyopaque, self));
                self.storage.release(index.remove(id).?);
                try std.testing.expect(index.get(id) == null);
            }
        }
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try slots.Storage(State).init(failing.allocator(), 4);
    defer storage.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var start: std.Io.Event = .unset;
    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    var initialized: usize = 0;
    defer {
        start.set(std.testing.io);
        for (threads[0..initialized]) |thread| thread.join();
    }
    for (&workers, &threads) |*worker, *thread| {
        worker.* = .{ .storage = &storage, .start = &start };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        initialized += 1;
    }
    start.set(std.testing.io);
    for (threads) |thread| thread.join();
    initialized = 0;
    for (workers) |worker| if (worker.failure) |err| return err;
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "QUIC stream storage: concurrent connection owners acquire and return one shared bounded pool" {
    inline for (.{ Doq, H3 }) |State| try concurrent(State);
}

fn earlyOpen(comptime State: type) !void {
    const Connection = struct { streams: slots.Index(State) };
    const quic = ti.transport.quic.runtime;
    const ngtcp2 = wizdns.platform.bindings.quic;
    var storage = try slots.Storage(State).init(std.testing.allocator, 1);
    defer storage.deinit();
    var first: Connection = .{ .streams = .init(&storage) };
    defer first.streams.deinit();
    var second: Connection = .{ .streams = .init(&storage) };
    defer second.streams.deinit();
    const opened = quic.streamOpenCallback(Connection);
    try std.testing.expectEqual(0, opened(null, 2, &first));
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expectEqual(0, opened(null, 0, &first));
    try std.testing.expect(first.streams.get(0) != null);
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectEqual(0, opened(null, 0, &first));
    try std.testing.expectEqual(ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE, opened(null, 0, &second));
    try std.testing.expect(second.streams.get(0) == null);
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectEqual(1, storage.snapshot().rejected);
}

test "QUIC stream storage: remote request open reserves storage before data and leaves control streams independent" {
    inline for (.{ Doq, H3 }) |State| try earlyOpen(State);
}

test "QUIC stream storage: listener metrics report the shared pool once independently of query admission" {
    const Queue = struct {
        pub fn queueStats(_: *@This()) wizdns.runtime.metrics.QueueMetrics {
            return .{ .depth = 1, .max_len = 2 };
        }
    };
    inline for (.{ Doq, H3 }) |State| {
        var storage = try slots.Storage(State).init(std.testing.allocator, 2);
        defer storage.deinit();
        var index = slots.Index(State).init(&storage);
        defer index.deinit();
        _ = try index.acquire(&index, 0);
        _ = try index.acquire(&index, 4);
        try std.testing.expectError(error.CapacityExceeded, index.acquire(&index, 8));
        var queries: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
        var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
        var runtime = ti.runtime.listener.datagram_runtime.Runtime.init(std.testing.allocator, &connections);
        runtime.configureAdmissionBudget(&queries, 2);
        runtime.runtime_metrics.report_query_capacity = false;
        const owners = ti.ingress.quic.connection_owner;
        var pool = try owners.Pool.init(std.testing.allocator, 2);
        defer pool.deinit();
        pool.dropped_count.store(3, .monotonic);
        const output = try ti.ingress.quic.send_queue.Queue.create(std.testing.allocator, 2, 2);
        defer output.destroy();
        var inputs: [0]owners.Packets = .{};
        var queues: [2]Queue = .{ .{}, .{} };
        var memory: ti.runtime.native_memory.Memory = undefined;
        memory.init(std.testing.allocator, 4096);
        defer memory.deinit();
        const allocated = memory.api.malloc.?(64, memory.api.user_data) orelse return error.OutOfMemory;
        defer memory.api.free.?(allocated, memory.api.user_data);
        try std.testing.expect(memory.api.malloc.?(4096, memory.api.user_data) == null);
        const Metrics = ti.ingress.quic.metrics_runtime.RuntimeCtx(Queue, State);
        var context: Metrics = .{ .native_memory = &memory, .stream_storage = &storage, .runtime = &runtime, .results = &queues, .incoming = &inputs, .input_pool = &pool, .output = output };
        try index.ids.open(5);
        try index.ids.open(7);
        try std.testing.expectError(error.CapacityExceeded, index.ids.open(9));
        const snapshot = Metrics.snapshot(&context);
        try std.testing.expectEqual(3, snapshot.ingress_queue_dropped);
        try std.testing.expectEqual(4096, snapshot.quic_native_capacity_bytes);
        try std.testing.expectEqual(memory.used_bytes.load(.monotonic), snapshot.quic_native_used_bytes);
        try std.testing.expectEqual(1, snapshot.quic_native_rejected);
        try std.testing.expectEqual(2, snapshot.quic_stream_capacity);
        try std.testing.expectEqual(2, snapshot.quic_stream_used);
        try std.testing.expectEqual(1, snapshot.quic_stream_rejected);
        try std.testing.expectEqual(2, snapshot.quic_id_range_capacity);
        try std.testing.expectEqual(2, snapshot.quic_id_range_used);
        try std.testing.expectEqual(1, snapshot.quic_id_range_rejected);
        try std.testing.expectEqual(0, snapshot.admission_hard_active_units);
        try std.testing.expectEqual(0, snapshot.inflight_jobs);
        try std.testing.expectEqual(0, queries.active.load(.acquire));
        try std.testing.expectEqual(2, snapshot.result_queue_depth);
        try std.testing.expectEqual(2, snapshot.result_queue_max_len);
        try std.testing.expectEqual(2, snapshot.packet_buffer_allocated);
    }
}
