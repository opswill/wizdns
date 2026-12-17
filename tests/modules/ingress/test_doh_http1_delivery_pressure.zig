// HTTP/1 reserved terminal delivery preserves capacity through owner cleanup.
const std = @import("std");
const wizdns = @import("wizdns");
const ConnectionIndex = wizdns.runtime.listener.connection_index.Index;
const ConnectionStorage = wizdns.runtime.listener.connection_index.Storage;
const work = wizdns.internals.ingress.doh.h1_poller_work;
const Body = wizdns.runtime.response_body.ResponseBody;
const Conn = struct { pending: usize = 1 };
const Result = struct { conn: *Conn, body: Body };
const Queue = wizdns.runtime.owner_mailbox.Mailbox(noreturn, noreturn, Result, void);
const Loop = struct {
    results: Queue,
    result_drain: std.ArrayList(Queue.Message) = .empty,
    connections_index: ConnectionIndex,
    finalized: usize = 0,
};
const Waker = struct {
    fail: bool = false,
    pub fn wake(self: *@This()) !void {
        if (self.fail) return error.WakeFailed;
    }
};
fn apply(loop: *Loop, conn: *Conn, input: Result) void {
    var result = input;
    result.body.deinit();
    conn.pending -= 1;
    // Capacity cannot be reused while protocol resources are still being released.
    std.debug.assert(loop.results.state().live == 1);
}
fn finalize(loop: *Loop, _: *Conn) void {
    loop.finalized += 1;
}

test "HTTP1 terminal consumption releases capacity and rejects stale delivery after slot reuse" {
    var conn: Conn = .{};
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .results = try Queue.init(std.testing.allocator, 1, 1), .connections_index = ConnectionIndex.initShared(storage) };
    defer loop.results.deinit();
    var wake: Waker = .{};
    defer loop.results.requestStop(&wake) catch unreachable;
    defer loop.result_drain.deinit(std.testing.allocator);
    try loop.result_drain.ensureTotalCapacity(std.testing.allocator, 1);
    try loop.connections_index.add(&conn);
    defer _ = loop.connections_index.remove(&conn);
    var old = try loop.results.reserveReceiver();
    defer old.deinit();
    _ = try old.complete(.{ .conn = &conn, .body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "response")) }, &wake);
    try std.testing.expectError(error.CapacityExceeded, loop.results.reserveReceiver());
    work.processResults(&loop, 1, apply, finalize);
    try std.testing.expectEqual(@as(usize, 0), conn.pending);
    try std.testing.expectEqual(@as(usize, 1), loop.finalized);
    var next = try loop.results.reserveReceiver();
    const ticket = next.ticket;
    try std.testing.expectEqual(old.ticket.slot, ticket.slot);
    try std.testing.expect(old.ticket.generation != ticket.generation);
    var stale = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "stale"));
    defer stale.deinit();
    try std.testing.expect((try old.complete(.{ .conn = &conn, .body = stale }, &wake)) == .ignored);
    try std.testing.expectEqualStrings("stale", stale.slice());
    next.deinit();
    try loop.results.abandon(ticket);
}

test "HTTP1 published result survives stop and wake failure without reusing freed connection" {
    var conn: Conn = .{};
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .results = try Queue.init(std.testing.allocator, 1, 2), .connections_index = ConnectionIndex.initShared(storage) };
    defer loop.results.deinit();
    defer loop.result_drain.deinit(std.testing.allocator);
    try loop.result_drain.ensureTotalCapacity(std.testing.allocator, 1);
    var wake: Waker = .{};
    var receiver = try loop.results.reserveReceiver();
    defer receiver.deinit();
    try loop.results.requestStop(&wake);
    try std.testing.expectError(error.Stopping, loop.results.reserveReceiver());
    wake.fail = true;
    const published = try receiver.complete(.{ .conn = &conn, .body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "response")) }, &wake);
    try std.testing.expectEqual(error.WakeFailed, published.published.?);
    work.processResults(&loop, 1, apply, finalize);
    try std.testing.expectEqual(@as(usize, 0), conn.pending);
    try std.testing.expectEqual(@as(usize, 0), loop.finalized);
    try std.testing.expectEqual(@as(usize, 0), loop.results.state().live);
}

test "HTTP1 inline and local failure rollback releases receiver before request destruction" {
    const pending = wizdns.internals.ingress.doh.h1_pending_request;
    const Connection = struct { allocator: std.mem.Allocator = std.testing.allocator };
    const Request = pending.PendingRequest(Connection, Queue.Receiver);
    var conn: Connection = .{};
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .results = try Queue.init(std.testing.allocator, 1, 7), .connections_index = ConnectionIndex.initShared(storage) };
    defer loop.results.deinit();
    var waker: Waker = .{};
    defer loop.results.requestStop(&waker) catch unreachable;
    var generation: u32 = 0;
    for (0..4) |_| {
        const request = try pending.createPendingRequest(Request, &conn, @splat(0), true);
        defer std.testing.allocator.destroy(request);
        defer request.deinit();
        request.receiver = try loop.results.reserveReceiver();
        try std.testing.expect(request.receiver.?.ticket.generation > generation);
        generation = request.receiver.?.ticket.generation;
        request.response_result.response_body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "inline response"));
        pending.abandonReceiver(&loop, request);
        try std.testing.expect(request.receiver == null);
        try std.testing.expectEqual(@as(usize, 0), loop.results.state().live);
        try std.testing.expectEqual(@as(usize, 0), loop.results.state().pending);
    }
}
