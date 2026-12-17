// Server-wide lane storage bounds skew, reentrant replacement and canceled publisher reuse.
const std = @import("std");
const internal = @import("wizdns").internals;
const runtime = internal.upstream.resolver.runtime_lane;
const Driver = internal.outbound.dns_client.tcp.TcpAsyncDriver;
const Controls = @import("../../../support/upstream/runtime_controls.zig").RuntimeControls;

const Sink = struct {
    dropped: usize = 0,
    fn complete(_: *anyopaque, response: internal.outbound.dns_client.async_driver.QueryResponse) void {
        var owned = response;
        owned.body.deinit();
    }
    fn drop(ctx: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.dropped += 1;
    }
    fn api(self: *@This()) runtime.CompletionSink {
        return .{ .ctx = self, .complete = complete, .drop = drop };
    }
};

fn submit(lane: *runtime.RuntimeLane, token: u64, sink: runtime.CompletionSink) !void {
    if (!lane.tryReserve(lane.operationCapacity())) return error.ReservationFailed;
    errdefer lane.releaseReservation();
    _ = try lane.submit(.{ .token = token, .request_id = "SHAREDU1".*, .dns_query = "query", .deadline_ns = std.math.maxInt(u64) }, sink, null);
}

test "shared lane storage: a skewed owner uses all slots and returns them across destinations without allocation" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    var storage = try runtime.Storage.init(failing.allocator(), 3);
    defer storage.deinit();
    const driver = try Driver.init(a, .{ .protocol = .tcp, .request_capacity = 8, .address = "127.0.0.1", .port = 9 });
    defer driver.asDriver().deinit();
    var drivers: [4]internal.outbound.dns_client.async_driver.AsyncDriver = @splat(driver.asDriver());
    const lanes = try runtime.alloc(a, &drivers, &storage);
    defer {
        for (lanes) |*lane| lane.deinit();
        a.free(lanes);
    }
    var controls = try Controls.init(a, lanes, 1);
    defer controls.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var sink: Sink = .{};
    for (0..6) |i| try submit(&lanes[2], @intCast(i + 1), sink.api());
    try std.testing.expectEqual(6, storage.entries.count());
    try std.testing.expectEqual(6, lanes[2].entry_count);
    try std.testing.expectError(error.CapacityExceeded, submit(&lanes[0], 7, sink.api()));
    try std.testing.expectError(error.DuplicateQueryToken, submit(&lanes[0], 1, sink.api()));
    lanes[0].cancel(1);
    try std.testing.expectEqual(6, lanes[2].controls.state().pending);
    lanes[2].stopOwned(error.Stopping);
    try std.testing.expectEqual(0, storage.entries.count());
    for (lanes, 0..) |*lane, i| {
        if (i == 2) continue;
        try submit(lane, @intCast(10 + i), sink.api());
        lane.stopOwned(error.Stopping);
    }
    try std.testing.expectEqual(0, storage.entries.count());
    try std.testing.expect(!failing.has_induced_failure);
    for (lanes) |*lane| try std.testing.expectEqual(0, lane.inflight());
}

test "shared lane storage: failure callbacks admit replacements while old records and stale publishers remain" {
    const a = std.testing.allocator;
    var storage = try runtime.Storage.init(a, 3);
    defer storage.deinit();
    const driver = try Driver.init(a, .{ .protocol = .tcp, .request_capacity = 8, .address = "127.0.0.1", .port = 9 });
    defer driver.asDriver().deinit();
    var drivers = [_]internal.outbound.dns_client.async_driver.AsyncDriver{ driver.asDriver(), driver.asDriver() };
    const lanes = try runtime.alloc(a, &drivers, &storage);
    defer {
        for (lanes) |*lane| lane.deinit();
        a.free(lanes);
    }
    var controls = try Controls.init(a, lanes, 1);
    defer controls.deinit();
    const Replacement = struct {
        lane: *runtime.RuntimeLane,
        sink: Sink = .{},
        completions: usize = 0,
        err: ?anyerror = null,
        fn complete(ctx: *anyopaque, response: internal.outbound.dns_client.async_driver.QueryResponse) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            std.debug.assert(response.err.? == error.ConnectionReset);
            self.completions += 1;
            if (self.completions == 1) {
                for (0..3) |i| submit(self.lane, @intCast(10 + i), self.sink.api()) catch |err| {
                    self.err = err;
                    return;
                };
            }
        }
    };
    var replacement = Replacement{ .lane = &lanes[1] };
    for (0..3) |i| try submit(&lanes[0], @intCast(i + 1), .{ .ctx = &replacement, .complete = Replacement.complete });
    var late = try lanes[0].entries_head.?.receiver.retain();
    defer late.deinit();
    lanes[0].failActive(error.ConnectionReset);
    try std.testing.expectEqual(3, replacement.completions);
    try std.testing.expect(replacement.err == null);
    try std.testing.expectEqual(3, lanes[1].entry_count);
    try std.testing.expectEqual(0, lanes[0].entry_count);
    try std.testing.expectEqual(3, storage.entries.count());
    try std.testing.expect((try late.cancel(3, &controls.controls[0].owner.loop)) == .ignored);
    for (10..13) |token| lanes[1].cancel(@intCast(token));
    for (lanes) |*lane| lane.stopOwned(error.Stopping);
    try std.testing.expectEqual(3, replacement.sink.dropped);
    try std.testing.expectEqual(0, storage.entries.count());
}

fn initializePool(a: std.mem.Allocator) !void {
    var storage = try runtime.Storage.init(a, 3);
    defer storage.deinit();
    const driver = try Driver.init(a, .{ .protocol = .tcp, .request_capacity = 8, .address = "127.0.0.1", .port = 9 });
    defer driver.asDriver().deinit();
    var drivers = [_]internal.outbound.dns_client.async_driver.AsyncDriver{ driver.asDriver(), driver.asDriver(), driver.asDriver() };
    const lanes = try runtime.alloc(a, &drivers, &storage);
    defer {
        for (lanes) |*lane| lane.deinit();
        a.free(lanes);
    }
    try std.testing.expectEqual(3, lanes.len);
}

test "shared lane storage: pool initialization rolls back every failed allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initializePool, .{});
}

test "shared lane storage: concurrent destinations publish unique records into one bounded index" {
    const a = std.testing.allocator;
    var storage = try runtime.Storage.init(a, 64);
    defer storage.deinit();
    const driver = try Driver.init(a, .{ .protocol = .tcp, .request_capacity = 8, .address = "127.0.0.1", .port = 9 });
    defer driver.asDriver().deinit();
    var drivers: [4]internal.outbound.dns_client.async_driver.AsyncDriver = @splat(driver.asDriver());
    const lanes = try runtime.alloc(a, &drivers, &storage);
    defer {
        for (lanes) |*lane| lane.deinit();
        a.free(lanes);
    }
    var controls = try Controls.init(a, lanes, 2);
    defer controls.deinit();
    var sink: Sink = .{};
    const Publisher = struct {
        lane: *runtime.RuntimeLane,
        sink: runtime.CompletionSink,
        base: u64,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            for (0..16) |i| submit(self.lane, self.base + i, self.sink) catch |err| {
                self.err = err;
                return;
            };
        }
    };
    var publishers: [4]Publisher = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    for (lanes, &publishers, &threads, 0..) |*lane, *publisher, *thread, i| {
        publisher.* = .{ .lane = lane, .sink = sink.api(), .base = @intCast(i * 16 + 1) };
        thread.* = try std.Thread.spawn(.{}, Publisher.run, .{publisher});
        started += 1;
    }
    for (threads) |thread| thread.join();
    started = 0;
    for (publishers) |publisher| try std.testing.expect(publisher.err == null);
    try std.testing.expectEqual(64, storage.entries.count());
    for (lanes) |*lane| {
        try std.testing.expectEqual(16, lane.entry_count);
        lane.stopOwned(error.Stopping);
    }
    try std.testing.expectEqual(0, storage.entries.count());
}
