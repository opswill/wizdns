// HTTP/2 completion cleanup after a client closes an inflight stream.

const std = @import("std");
const wizdns = @import("wizdns");
const ResponseBody = wizdns.runtime.response_body.ResponseBody;
const processor = wizdns.internals.ingress.doh.h2_result_processor;

const Stream = struct {
    inflight_query: bool = true,
    close_pending: bool = true,
    stream_id: i32 = 1,
    destroyed: bool = false,
    responses: usize = 0,
};

const Connection = struct {
    closed: std.atomic.Value(bool) = .init(false),
    conn_ctx: usize = 0,
    session: ?*usize = null,
    pending: usize = 1,
    reaped: std.atomic.Value(bool) = .init(false),
    result_touch_queued: bool = false,
    touch_link: wizdns.runtime.intrusive_list.Link(@This()) = .{},
    tls_session: u8 = 0,
    allocator: std.mem.Allocator = std.testing.allocator,
    pending_send: u8 = 0,
    pending_send_off: usize = 0,
    pending_send_wait: u8 = 0,
    refreshes: usize = 0,
    registrations: usize = 0,
    close_on_last: bool = false,
    pub fn refreshIdleDeadline(self: *@This()) void {
        self.refreshes += 1;
    }

    pub fn finishInflightQuery(self: *Connection) void {
        self.pending -= 1;
    }
};

const Result = struct {
    conn: *Connection,
    stream_state: *Stream,
    stream_id: i32 = 1,
    request_id: [8]u8 = @splat('x'),
    kind: enum { drop, response, @"error" },
    status: u16 = 200,
    content_type: []const u8 = "application/dns-message",
    body: ResponseBody = .empty,
};

const Queue = wizdns.runtime.owner_mailbox.Mailbox(noreturn, noreturn, Result, void);
const Loop = struct {
    results: Queue,
    result_drain: std.ArrayList(Queue.Message) = .empty,
    touched_conns: wizdns.runtime.intrusive_list.List(Connection, "touch_link") = .{},
    closed_results: usize = 0,
    retained_touches: usize = 0,
    closed_connections: usize = 0,
};
const Waker = struct {
    fail: bool = false,
    pub fn wake(self: *@This()) !void {
        if (self.fail) return error.WakeFailed;
    }
};
const Context = struct {
    const CloseReason = enum { internal_error };
    pub const scope = "test.h2";

    pub fn destroyStream(count: *usize, state: *Stream) void {
        count.* += 1;
        state.destroyed = true;
    }

    pub fn processClosingConn(loop: anytype, conn: *Connection) void {
        if (@TypeOf(loop) == *Loop) {
            std.debug.assert(!conn.result_touch_queued and conn.touch_link.prev == null and conn.touch_link.next == null);
            loop.closed_results += 1;
        }
    }
    pub fn flushSendNonBlocking(tls: *u8, _: anytype, _: anytype, _: anytype, _: anytype, _: anytype) !void {
        if (tls.* == 255) return error.FlushFailed;
        tls.* += 1;
    }
    pub fn updatePollRegistration(_: anytype, conn: *Connection) !void {
        conn.registrations += 1;
    }
    pub fn driveErrorReason(_: anyerror) CloseReason {
        return .internal_error;
    }

    pub fn maybeCloseConnection(loop: anytype, conn: *Connection) bool {
        if (@TypeOf(loop) == *Loop and conn.close_on_last and conn.pending == 0) {
            std.debug.assert(conn.result_touch_queued);
            conn.closed.store(true, .release);
            loop.retained_touches += 1;
        }
        return false;
    }

    pub fn resetStream(count: ?*usize, _: i32) !void {
        const reset_count = count orelse return error.UnexpectedReset;
        reset_count.* += 1;
    }

    pub fn submitResponseForState(_: ?*usize, state: *Stream, _: u16, _: []const u8, body: *ResponseBody) !void {
        state.responses += 1;
        body.deinit();
    }

    pub fn closeConnection(loop: anytype, conn: *Connection, _: CloseReason, _: []const u8) void {
        std.debug.assert(!conn.result_touch_queued and conn.touch_link.prev == null and conn.touch_link.next == null);
        if (@TypeOf(loop) == *Loop) loop.closed_connections += 1;
    }
};

test "ingress.doh.h2: closed stream is reclaimed for every late result kind" {
    const Handler = processor.Handler(Context);
    for ([_]@FieldType(Result, "kind"){ .drop, .response, .@"error" }) |kind| {
        var conn = Connection{};
        var stream = Stream{};
        var loop: usize = 0;
        const bytes = try std.testing.allocator.dupe(u8, "late response");
        Handler.processInlineResult(&loop, Result{
            .conn = &conn,
            .stream_state = &stream,
            .kind = kind,
            .body = ResponseBody.allocatorOwned(std.testing.allocator, bytes),
        });
        try std.testing.expectEqual(@as(usize, 0), conn.pending);
        try std.testing.expectEqual(@as(usize, 1), conn.conn_ctx);
        try std.testing.expect(!stream.inflight_query);
    }
}

test "HTTP2 active drop resets stream and borrowed error follows response cleanup" {
    const Handler = processor.Handler(Context);
    for ([_]@FieldType(Result, "kind"){ .drop, .@"error" }) |kind| {
        var resets: usize = 0;
        var conn: Connection = .{ .session = &resets };
        var stream: Stream = .{ .close_pending = false };
        var loop: usize = 0;
        Handler.processInlineResult(&loop, Result{
            .conn = &conn,
            .stream_state = &stream,
            .kind = kind,
            .body = if (kind == .drop) .empty else ResponseBody.borrowed("upstream failure"),
        });
        try std.testing.expectEqual(@as(usize, if (kind == .drop) 1 else 0), resets);
        try std.testing.expectEqual(@as(usize, if (kind == .drop) 0 else 1), stream.responses);
        try std.testing.expectEqual(@as(usize, 0), conn.pending);
        try std.testing.expect(!stream.inflight_query);
        try std.testing.expect(!stream.destroyed);
    }
}

test "HTTP2 retained results drain closed streams after stop and failed notification" {
    const Handler = processor.Handler(Context);
    for ([_]@FieldType(Result, "kind"){ .drop, .response, .@"error" }) |kind| {
        var conn: Connection = .{ .closed = .init(true) };
        var stream: Stream = .{};
        var loop: Loop = .{ .results = try Queue.init(std.testing.allocator, 1, 5) };
        defer loop.results.deinit();
        defer loop.result_drain.deinit(std.testing.allocator);
        try loop.result_drain.ensureTotalCapacity(std.testing.allocator, 1);
        var waker: Waker = .{};
        var receiver = try loop.results.reserveReceiver();
        defer receiver.deinit();
        try loop.results.requestStop(&waker);
        try std.testing.expectError(error.Stopping, loop.results.reserveReceiver());
        waker.fail = true;
        const publication = try receiver.complete(.{
            .conn = &conn,
            .stream_state = &stream,
            .kind = kind,
            .body = ResponseBody.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "late response")),
        }, &waker);
        try std.testing.expectEqual(error.WakeFailed, publication.published.?);
        Handler.processResults(&loop);
        try std.testing.expectEqual(@as(usize, 0), conn.pending);
        try std.testing.expectEqual(@as(usize, 1), conn.conn_ctx);
        try std.testing.expectEqual(@as(usize, 1), loop.closed_results);
        try std.testing.expect(!stream.inflight_query);
        try std.testing.expectEqual(@as(usize, 0), loop.results.state().live);
        try std.testing.expectEqual(@as(usize, 0), loop.results.state().pending);
    }
}

test "HTTP2 result touches coalesce per connection and detach before close or flush failure" {
    const Handler = processor.Handler(Context);
    for ([_]bool{ false, true }) |fail_flush| {
        var closing: Connection = .{ .pending = 2, .close_on_last = true };
        var active: Connection = .{ .pending = 2, .tls_session = if (fail_flush) 255 else 0 };
        var streams = [_]Stream{ .{}, .{ .close_pending = false }, .{}, .{ .close_pending = false } };
        var loop: Loop = .{ .results = try Queue.init(std.testing.allocator, 4, 5) };
        defer loop.results.deinit();
        defer loop.result_drain.deinit(std.testing.allocator);
        try loop.result_drain.ensureTotalCapacity(std.testing.allocator, 4);
        var waker: Waker = .{};
        defer loop.results.requestStop(&waker) catch unreachable;
        for (&streams, 0..) |*stream, i| {
            var receiver = try loop.results.reserveReceiver();
            defer receiver.deinit();
            _ = try receiver.complete(.{
                .conn = if (i % 2 == 0) &closing else &active,
                .stream_state = stream,
                .kind = .response,
                .body = ResponseBody.borrowed("response"),
            }, &waker);
        }

        Handler.processResults(&loop);
        try std.testing.expectEqual(@as(usize, 1), loop.retained_touches);
        try std.testing.expectEqual(@as(usize, 1), loop.closed_results);
        try std.testing.expectEqual(@as(usize, @intFromBool(fail_flush)), loop.closed_connections);
        try std.testing.expectEqual(@as(usize, 1), active.refreshes);
        try std.testing.expectEqual(@as(usize, @intFromBool(!fail_flush)), active.registrations);
        try std.testing.expectEqual(@as(usize, 0), closing.refreshes);
        try std.testing.expectEqual(@as(usize, 0), loop.touched_conns.len);
        for ([_]*Connection{ &closing, &active }) |conn| {
            try std.testing.expectEqual(@as(usize, 0), conn.pending);
            try std.testing.expectEqual(@as(usize, if (conn == &closing) 2 else 0), conn.conn_ctx);
            try std.testing.expect(!conn.result_touch_queued);
            try std.testing.expect(conn.touch_link.prev == null and conn.touch_link.next == null);
        }
        try std.testing.expectEqual(@as(usize, 2), streams[1].responses + streams[3].responses);
        try std.testing.expectEqual(@as(usize, 0), loop.results.state().live);
    }
}
