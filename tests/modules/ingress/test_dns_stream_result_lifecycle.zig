// DNS stream result delivery finalizes each closed connection exactly once.
const std = @import("std");
const wizdns = @import("wizdns");
const Body = wizdns.runtime.response_body.ResponseBody;
const Result = wizdns.runtime.listener.query_result.QueryResult;
const Address = wizdns.platform.compat.dns_resolve;
const TestConn = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    dispatcher: *wizdns.query.Dispatcher = undefined,
    listener_name: []const u8 = "test",
    peer_addr: Address.Address = undefined,
    request_count: usize = 0,
    query_buf: ?[]u8 = null,
    query_len: usize = 0,
    receiver: ?Queue.Receiver = null,
    operation: wizdns.query.operation.Operation = .init(),
    closed: std.atomic.Value(bool) = .init(false),
    query_refs: std.atomic.Value(usize) = .init(1),
    current_request_id: [8]u8 = @splat(0),
    phase: enum { reading_len, waiting_query, writing } = .waiting_query,
    deadline_ns: ?u64 = null,
    response_prefix: [2]u8 = @splat(0),
    response_prefix_off: usize = 0,
    response_body_owner: Body = .empty,
    response_body: []const u8 = &.{},
    response_body_off: usize = 0,
    pub fn cleanupResponse(self: *@This()) void {
        self.response_body_owner.deinit();
    }
    pub fn setReadInterest(_: *@This()) void {}
    pub fn setWriteInterest(_: *@This()) void {}
};
const Event = struct { conn: *TestConn, result: Result };
const Queue = wizdns.runtime.owner_mailbox.Mailbox(noreturn, noreturn, Event, void);
const Mail = Queue.Message;
const Waker = struct {
    fail: bool = false,
    pub fn wake(self: *@This()) !void {
        if (self.fail) return error.WakeFailed;
    }
};
const TestPoller = struct {
    results: Queue,
    result_drain: std.ArrayList(Mail) = .empty,
    runtime: struct {
        runtime_metrics: wizdns.runtime.metrics.RuntimeMetrics = .{},
        pub fn tryAdmitInflightQuery(self: *@This()) !void {
            self.runtime_metrics.noteInflightInc();
        }
        pub fn finishInflightQuery(self: *@This()) void {
            self.runtime_metrics.noteInflightDec();
        }
    } = .{},
    stats: wizdns.runtime.listener.stream_stats.StreamPollerStats = .{},
    registration_fails: bool = true,
    response_drives: usize = 0,
    finalizations: usize = 0,
};
const Flow = wizdns.internals.ingress.dns_stream.query_flow.Handler(struct {
    pub const Address = wizdns.platform.compat.dns_resolve;
    pub const scope = "test.stream";
    pub const protocol_log = "tcp/dot";
    pub const Poller = TestPoller;
    pub const Conn = TestConn;
    pub const ResultEvent = Event;
    pub fn driveResponse(poller: *TestPoller, conn: *TestConn) void {
        poller.response_drives += 1;
        closeConnection(poller, conn, .internal_error, "writer reached");
    }
    pub fn updatePollRegistration(poller: *TestPoller, _: *TestConn) !void {
        if (poller.registration_fails) return error.RegistrationFailed;
    }
    pub fn appendCompletion(_: *TestConn, _: u64, _: wizdns.upstream.async_operation.UpstreamCompletion) void {
        unreachable;
    }
    pub fn finalizeClosedConnection(poller: *TestPoller, _: *TestConn) void {
        poller.finalizations += 1;
    }
    pub fn closeConnection(poller: *TestPoller, conn: *TestConn, _: anytype, _: []const u8) void {
        if (!conn.closed.swap(true, .acq_rel)) finalizeClosedConnection(poller, conn);
    }
});

test "DNS stream terminal consumption releases capacity and finalizes closed connections once" {
    for ([_]bool{ false, true }) |already_closed| {
        const Kind = enum { response, drop, oversized };
        for (std.enums.values(Kind)) |kind| {
            var conn: TestConn = .{};
            conn.closed.store(already_closed, .release);
            var poller: TestPoller = .{ .results = try Queue.init(std.testing.allocator, 1, 1) };
            defer poller.results.deinit();
            var waker: Waker = .{};
            defer poller.results.requestStop(&waker) catch unreachable;
            defer poller.result_drain.deinit(std.testing.allocator);
            try poller.result_drain.ensureTotalCapacity(std.testing.allocator, 4);
            defer conn.cleanupResponse();
            poller.runtime.runtime_metrics.noteInflightInc();
            var receiver = try poller.results.reserveReceiver();
            defer receiver.deinit();
            const event: Event = .{
                .conn = &conn,
                .result = if (kind == .drop) .{ .drop = true } else .{
                    .response_body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.alloc(u8, if (kind == .oversized) 65536 else 8)),
                },
            };
            try std.testing.expect((try receiver.complete(event, &waker)).published == null);
            try std.testing.expectError(error.CapacityExceeded, poller.results.reserveReceiver());
            Flow.processReadyResults(&poller);
            try std.testing.expectEqual(@as(usize, 1), poller.finalizations);
            try std.testing.expectEqual(@as(usize, 0), conn.query_refs.load(.acquire));
            try std.testing.expectEqual(@as(usize, 0), poller.runtime.runtime_metrics.inflight_jobs.load(.acquire));
            var next = try poller.results.reserveReceiver();
            const ticket = next.ticket;
            next.deinit();
            try poller.results.abandon(ticket);
        }
    }
}

test "DNS stream retained completion drains after stop even when wake failed" {
    var conn: TestConn = .{};
    conn.closed.store(true, .release);
    var poller: TestPoller = .{ .results = try Queue.init(std.testing.allocator, 1, 2) };
    defer poller.results.deinit();
    defer poller.result_drain.deinit(std.testing.allocator);
    try poller.result_drain.ensureTotalCapacity(std.testing.allocator, 1);
    var waker: Waker = .{};
    var receiver = try poller.results.reserveReceiver();
    defer receiver.deinit();
    poller.runtime.runtime_metrics.noteInflightInc();
    try poller.results.requestStop(&waker);
    try std.testing.expectError(error.Stopping, poller.results.reserveReceiver());
    waker.fail = true;
    const publication = try receiver.complete(.{ .conn = &conn, .result = .{
        .response_body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.alloc(u8, 8)),
    } }, &waker);
    try std.testing.expectEqual(error.WakeFailed, publication.published.?);
    Flow.processReadyResults(&poller);
    try std.testing.expectEqual(@as(usize, 1), poller.finalizations);
    try std.testing.expectEqual(@as(usize, 0), conn.query_refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), poller.runtime.runtime_metrics.inflight_jobs.load(.acquire));
}

test "DNS stream stale receiver cannot deliver into a reused result slot" {
    var conn: TestConn = .{};
    conn.closed.store(true, .release);
    var poller: TestPoller = .{ .results = try Queue.init(std.testing.allocator, 1, 3) };
    defer poller.results.deinit();
    var waker: Waker = .{};
    defer poller.results.requestStop(&waker) catch unreachable;
    defer poller.result_drain.deinit(std.testing.allocator);
    try poller.result_drain.ensureTotalCapacity(std.testing.allocator, 1);
    var previous = try poller.results.reserveReceiver();
    defer previous.deinit();
    poller.runtime.runtime_metrics.noteInflightInc();
    _ = try previous.complete(.{ .conn = &conn, .result = .{ .drop = true } }, &waker);
    try std.testing.expect((try previous.complete(.{ .conn = &conn, .result = .{ .drop = true } }, &waker)) == .ignored);
    Flow.processReadyResults(&poller);
    var current = try poller.results.reserveReceiver();
    defer current.deinit();
    try std.testing.expectEqual(previous.ticket.slot, current.ticket.slot);
    try std.testing.expect(previous.ticket.generation != current.ticket.generation);
    var late: Result = .{ .response_body = Body.allocatorOwned(std.testing.allocator, try std.testing.allocator.alloc(u8, 8)) };
    defer late.deinit();
    try std.testing.expect((try previous.complete(.{ .conn = &conn, .result = late }, &waker)) == .ignored);
    try std.testing.expectEqual(@as(usize, 8), late.response_body.slice().len);
    conn.query_refs.store(1, .release);
    poller.runtime.runtime_metrics.noteInflightInc();
    _ = try current.complete(.{ .conn = &conn, .result = .{ .drop = true } }, &waker);
    Flow.processReadyResults(&poller);
    try std.testing.expectEqual(@as(usize, 2), poller.finalizations);
    try std.testing.expectEqual(@as(usize, 0), conn.query_refs.load(.acquire));
}

test "DNS stream synchronous submit failure leaves response to the current drive batch" {
    const allocator = std.testing.allocator;
    var server: wizdns.upstream.Server = .{
        .name = "unprepared",
        .allocator = allocator,
        .resolver = .{ .workers = 1, .name = "unprepared", .allocator = allocator, .query_limit = 1, .protocol_type = .tcp },
    };
    defer server.deinit();
    var dispatcher: wizdns.query.Dispatcher = .{
        .upstream = .{ .server = &server },
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, 1, 1),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();
    const query = try @import("../../support/dns/dns_helpers.zig").buildDnsQuery(allocator, 0x1234, "submit.test", 1);
    defer allocator.free(query);
    var conn: TestConn = .{
        .dispatcher = &dispatcher,
        .peer_addr = try Address.parseIpLiteral("127.0.0.1", 0),
        .query_buf = query,
        .query_len = query.len,
        .query_refs = .init(0),
    };
    defer conn.operation.deinit();
    defer conn.cleanupResponse();
    var poller: TestPoller = .{ .results = try Queue.init(allocator, 1, 1), .registration_fails = false };
    defer poller.results.deinit();
    var waker: Waker = .{};
    defer poller.results.requestStop(&waker) catch unreachable;
    Flow.submitQuery(&poller, &conn);
    try std.testing.expectEqual(@as(usize, 0), poller.response_drives);
    try std.testing.expectEqual(.writing, conn.phase);
    try std.testing.expect(!conn.closed.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), conn.query_refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), poller.runtime.runtime_metrics.inflight_jobs.load(.acquire));
    try std.testing.expect(conn.receiver == null);
    try std.testing.expectEqual(@as(u4, 2), @as(u4, @truncate(conn.response_body[3])));
    var next = try poller.results.reserveReceiver();
    const ticket = next.ticket;
    next.deinit();
    try poller.results.abandon(ticket);
}
