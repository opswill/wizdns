// HTTP/1 connection drivers defer read reentry and stop after synchronous destruction.
const std = @import("std");
const wizdns = @import("wizdns");
const ConnectionIndex = wizdns.runtime.listener.connection_index.Index;
const ConnectionStorage = wizdns.runtime.listener.connection_index.Storage;
const Body = wizdns.runtime.response_body.ResponseBody;
const Pending = struct {
    pub fn deinit(_: *@This()) void {}
};
const Response = struct {
    request_id: [8]u8 = @splat(0),
    response_ready: bool = true,
    response_drop: bool = false,
    response_status: u16 = 200,
    response_content_type: []const u8 = "application/dns-message",
    response_result: wizdns.runtime.listener.query_result.QueryResult = .{},
    keep_alive: bool = true,
};
const Conn = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    closed: std.atomic.Value(bool) = .init(false),
    phase: enum { reading, writing } = .reading,
    wait_io: enum { read, write } = .read,
    response_body_len: usize = 0,
    current_request_id: [8]u8 = @splat(0),
    request_keep_alive: bool = true,
    close_after_response: bool = false,
    pending: ?*Pending = null,
    response: Response = .{},
    close_reason: ?enum { drop } = null,
    deadline_ns: ?u64 = null,
    pub fn cleanupResponseBody(self: *@This()) void {
        self.response_body_len = 0;
    }
    pub fn prepareResponseBody(_: *@This(), _: u16, _: []const u8, _: []const u8, _: bool, _: *Body) anyerror!void {
        return error.ResponsePreparationFailed;
    }
};
const Loop = struct {
    connections_index: ConnectionIndex,
    deferred_reads: usize = 0,
    requests: usize = 0,
    destroy_request: bool = false,
};
const Context = struct {
    pub const scope = "test.http1";
    pub const max_read_steps_per_event = 32;
    pub const max_write_steps_per_event = 32;
    pub fn deferReady(loop: *Loop, _: *Conn, io: anytype) void {
        if (io == .read) loop.deferred_reads += 1;
    }
    pub fn connCanAcceptMoreRequests(_: *Conn) bool {
        return true;
    }
    pub fn maybeStartQueuedHeadResponse(_: *Loop, _: *Conn, _: []const u8) void {}
    pub fn tryReadRequestNonBlocking(_: *Conn) anyerror!?u8 {
        return 1;
    }
    pub fn updatePollRegistration(_: *Loop, _: *Conn) anyerror!void {}
    pub fn closeConnection(loop: *Loop, conn: *Conn, _: anytype, _: []const u8) void {
        _ = loop.connections_index.remove(conn);
        conn.allocator.destroy(conn);
    }
    pub fn requestErrorResponse(_: anyerror) struct { status: u16, body: []const u8 } {
        return .{ .status = 400, .body = "bad request" };
    }
    pub fn respondSimpleError(_: *Loop, _: *Conn, _: usize, _: bool, _: u16, _: []const u8, _: []const u8, _: anytype) void {}
    pub fn reasonPhrase(_: u16) []const u8 {
        return "Bad Request";
    }
    pub fn connHasReadyHeadResponse(_: *Conn) bool {
        return false;
    }
    pub fn maybeStartHeadResponse(_: *Loop, _: *Conn) bool {
        return false;
    }
    pub fn handleRequest(loop: *Loop, conn: *Conn, _: u8) void {
        loop.requests += 1;
        if (loop.destroy_request) closeConnection(loop, conn, .completed, "done");
    }
    pub fn writeResponseNonBlocking(_: *Conn) anyerror!bool {
        return true;
    }
    pub fn popHeadPendingRequest(conn: *Conn) ?*Pending {
        const pending = conn.pending;
        conn.pending = null;
        return pending;
    }
    pub fn connHasPendingRequests(_: *Conn) bool {
        return false;
    }
    pub fn connHasInflightRequests(_: *Conn) bool {
        return false;
    }
    pub fn updateReadDeadline(_: *Conn) void {}
    pub fn connHasPendingInput(_: *Conn) bool {
        return true;
    }
};
const Flow = wizdns.internals.ingress.doh.h1_connection_flow.Handler(Context);
const ResponseFlow = wizdns.internals.ingress.doh.h1_response_flow.Handler(struct {
    pub const scope = Context.scope;
    pub const http_request_timeout_ms = 5000;
    pub const closeConnection = Context.closeConnection;
    pub const connHasInflightRequests = Context.connHasInflightRequests;
    pub fn headPendingRequest(conn: *Conn) ?*Response {
        return &conn.response;
    }
    pub fn pendingRequestCount(_: *Conn) usize {
        return 1;
    }
    pub fn computeDeadlineNs(timeout: u64) u64 {
        return timeout;
    }
});

test "HTTP1 response with buffered input defers reading without recursive request execution" {
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .connections_index = ConnectionIndex.initShared(storage) };
    var conn: Conn = .{ .phase = .writing, .pending = try std.testing.allocator.create(Pending) };
    Flow.driveWritable(&loop, &conn);
    try std.testing.expectEqual(@as(usize, 1), loop.deferred_reads);
    try std.testing.expectEqual(@as(usize, 0), loop.requests);
    try std.testing.expectEqual(.reading, conn.phase);
}

test "HTTP1 reader stops when an inline request destroys its connection" {
    const storage = try ConnectionStorage.create(std.testing.allocator, 1);
    defer storage.destroy();
    var loop: Loop = .{ .destroy_request = true, .connections_index = ConnectionIndex.initShared(storage) };
    const conn = try std.testing.allocator.create(Conn);
    conn.* = .{};
    loop.connections_index.add(conn) catch |err| {
        std.testing.allocator.destroy(conn);
        return err;
    };
    defer if (loop.connections_index.remove(conn)) std.testing.allocator.destroy(conn);
    Flow.driveReadable(&loop, conn);
    try std.testing.expectEqual(@as(usize, 1), loop.requests);
    try std.testing.expectEqual(@as(usize, 0), storage.used);
}

test "HTTP1 dropped and unpreparable responses never request writes after destruction" {
    for ([_]bool{ false, true }) |drop| {
        const storage = try ConnectionStorage.create(std.testing.allocator, 1);
        defer storage.destroy();
        var loop: Loop = .{ .connections_index = ConnectionIndex.initShared(storage) };
        const conn = try std.testing.allocator.create(Conn);
        conn.* = .{};
        conn.response.response_drop = drop;
        loop.connections_index.add(conn) catch |err| {
            std.testing.allocator.destroy(conn);
            return err;
        };
        defer if (loop.connections_index.remove(conn)) std.testing.allocator.destroy(conn);
        try std.testing.expect(!ResponseFlow.maybeStartHeadResponse(&loop, conn));
        try std.testing.expectEqual(@as(usize, 0), storage.used);
    }
}
