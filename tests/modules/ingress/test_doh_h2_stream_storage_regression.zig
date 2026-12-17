// Shared H2 stream slots bound all owners and retain canceled queries until completion.
const std = @import("std");
const wizdns = @import("wizdns");
const doh = wizdns.internals.ingress.doh;
const Storage = doh.h2_stream_storage.Storage;
const Context = doh.h2_context.ConnContext;
const Stream = doh.h2_stream_state.StreamState;
const Body = wizdns.runtime.response_body.ResponseBody;
const compat = wizdns.platform.compat;

fn context(storage: *Storage, owner: *u8) Context {
    return Context.init(storage, owner, undefined, compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1), undefined);
}

test "H2 shared stream storage permits owner skew and arbitrary active removal without allocations" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Storage.init(failing.allocator(), 257);
    defer storage.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var owners: [4]u8 = @splat(0);
    for (&owners) |*owner| {
        var conn = context(&storage, owner);
        defer conn.deinit();
        var streams: [257]*Stream = undefined;
        for (&streams, 0..) |*state, i| {
            state.* = try conn.createStream(@intCast(i * 2 + 1));
            try state.*.applyHeader(":path", "/dns-query");
            try state.*.appendBody("query");
            try std.testing.expect(state.*.owner_conn == conn.owner_conn);
        }
        try std.testing.expectEqual(257, storage.used);
        try std.testing.expectError(error.CapacityExceeded, conn.createStream(999));
        for ([_]usize{ 0, 128, 256 }) |i| {
            doh.h2_context.destroyStream(&conn, streams[i]);
            const reused = try conn.createStream(7);
            try std.testing.expect(reused == streams[i]);
            try std.testing.expect(reused.method == null and reused.pathSlice() == null);
            try std.testing.expectEqual(0, reused.bodySlice().len);
            try std.testing.expectEqual(257, conn.active_streams.len);
        }
        conn.deinit();
        try std.testing.expectEqual(0, storage.used);
    }
    const snapshot = storage.snapshot();
    try std.testing.expectEqual(257, snapshot.capacity);
    try std.testing.expectEqual(0, snapshot.used);
    try std.testing.expectEqual(4, snapshot.rejected);
    try std.testing.expect(!failing.has_induced_failure);
}

test "H2 canceled stream retains its shared slot and releases all payload storage on completion" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Storage.init(failing.allocator(), 2);
    defer storage.deinit();
    const baseline = failing.allocated_bytes - failing.freed_bytes;
    var first_owner: u8 = 0;
    var second_owner: u8 = 0;
    var first = context(&storage, &first_owner);
    defer first.deinit();
    var second = context(&storage, &second_owner);
    defer second.deinit();
    const state = try first.createStream(1);
    const sibling = try second.createStream(1);
    try state.applyHeader(":path", "/owned/path");
    var bytes: [4096]u8 = @splat('q');
    try state.appendBody(&bytes);
    const flag = try state.ensureCancelFlag();
    _ = flag.retain();
    defer flag.release();
    state.response = doh.h2_response_state.ResponseState.init(200, Body.allocatorOwned(failing.allocator(), try failing.allocator().dupe(u8, "response")));
    state.inflight_query = true;
    first.closeStreamState(state);
    try std.testing.expect(flag.isCanceled());
    try std.testing.expect(state.close_pending);
    try std.testing.expectEqual(2, storage.used);
    try std.testing.expectError(error.CapacityExceeded, second.createStream(3));
    state.inflight_query = false;
    doh.h2_context.destroyStream(&first, state);
    try std.testing.expectEqual(1, storage.used);
    const reused = try second.createStream(3);
    try std.testing.expect(state == reused);
    try std.testing.expect(reused.response == null and reused.cancel_requested == null and !reused.close_pending);
    try std.testing.expect(reused.path_owned == null and reused.body_heap.capacity == 0);
    try std.testing.expect(sibling.owner_conn == second.owner_conn and sibling.stream_id == 1);
    second.deinit();
    // The external cancel reference is deliberately still alive.
    try std.testing.expectEqual(baseline + @sizeOf(@TypeOf(flag.*)), failing.allocated_bytes - failing.freed_bytes);
}

const Concurrent = struct {
    storage: *Storage,
    failed: std.atomic.Value(bool) = .init(false),

    fn run(self: *@This()) void {
        var owner: u8 = 0;
        var conn = context(self.storage, &owner);
        defer conn.deinit();
        for (0..1000) |_| {
            const first = conn.createStream(1) catch {
                self.failed.store(true, .release);
                return;
            };
            defer doh.h2_context.destroyStream(&conn, first);
            const second = conn.createStream(3) catch {
                self.failed.store(true, .release);
                return;
            };
            defer doh.h2_context.destroyStream(&conn, second);
            if (first == second or first.stream_id != 1 or first.owner_conn != conn.owner_conn or second.stream_id != 3 or second.owner_conn != conn.owner_conn) self.failed.store(true, .release);
        }
    }
};

test "H2 shared stream storage isolates concurrent owners without hot allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Storage.init(failing.allocator(), 8);
    defer storage.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var shared: Concurrent = .{ .storage = &storage };
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    for (&threads) |*thread| {
        thread.* = try std.Thread.spawn(.{}, Concurrent.run, .{&shared});
        started += 1;
    }
    for (threads) |thread| thread.join();
    started = 0;
    try std.testing.expect(!shared.failed.load(.acquire));
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expect(!failing.has_induced_failure);
}

fn initialize(allocator: std.mem.Allocator) !void {
    var storage = try Storage.init(allocator, 2);
    defer storage.deinit();
    var owner: u8 = 0;
    var conn = context(&storage, &owner);
    defer conn.deinit();
    const state = try conn.createStream(1);
    try state.applyHeader(":path", "/allocated/path");
    var bytes: [4096]u8 = @splat('q');
    try state.appendBody(&bytes);
    _ = try state.ensureCancelFlag();
}

test "H2 shared stream storage and partial request initialization roll back every allocation" {
    try std.testing.expectError(error.InvalidCapacity, Storage.init(std.testing.allocator, 0));
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initialize, .{});
}
