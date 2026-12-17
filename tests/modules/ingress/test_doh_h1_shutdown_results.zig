// HTTP/1 final result cleanup releases bodies, request ownership and references under OOM.
const std = @import("std");
const wizdns = @import("wizdns");
const cleanup = wizdns.internals.ingress.doh.h1_queue_cleanup;
const Body = wizdns.runtime.response_body.ResponseBody;

const Request = struct {
    released: *usize,
    pub fn deinit(self: *Request) void {
        self.released.* += 1;
    }
};
const Pending = struct {
    count: usize,
    pub fn remove(self: *Pending, _: *Request) bool {
        if (self.count == 0) return false;
        self.count -= 1;
        return true;
    }
};
const Connection = struct {
    admission: ?*wizdns.runtime.capacity.Capacity = null,
    allocator: std.mem.Allocator,
    runtime: *wizdns.runtime.listener.stream_runtime.Runtime,
    query_refs: std.atomic.Value(usize),
    closed: std.atomic.Value(bool) = .init(false),
    reaped: std.atomic.Value(bool) = .init(false),
    pending_requests: Pending,
    pub fn deinitResources(_: *Connection) void {}
};
const Result = struct { conn: *Connection, request: *Request, result: Body };
const Queue = wizdns.runtime.owner_mailbox.Mailbox(noreturn, noreturn, Result, void);
const Event = Queue.Message;

test "ingress HTTP1: reserved completions drain after stop without allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    var runtime = try wizdns.runtime.listener.stream_runtime.Runtime.init(allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 40 };
    runtime.configureAdmissionBudget(&capacity, 40);
    var conn: Connection = .{ .allocator = allocator, .runtime = &runtime, .query_refs = .init(40), .pending_requests = .{ .count = 40 } };
    var queue = try Queue.init(allocator, 40, 1);
    defer queue.deinit();
    defer cleanup.drainResultQueue(Event, &queue);
    var released: usize = 0;
    const Wake = struct {
        pub fn wake(_: *@This()) !void {}
    };
    var wake: Wake = .{};
    var receivers: [40]Queue.Receiver = undefined;
    for (&receivers) |*receiver| receiver.* = try queue.reserveReceiver();
    defer for (&receivers) |*receiver| receiver.deinit();
    try queue.requestStop(&wake);
    try std.testing.expectError(error.Stopping, queue.reserveReceiver());
    for (&receivers) |*receiver| {
        const request = try allocator.create(Request);
        request.* = .{ .released = &released };
        const bytes = allocator.dupe(u8, "response") catch |err| {
            allocator.destroy(request);
            return err;
        };
        const event: Result = .{ .conn = &conn, .request = request, .result = Body.allocatorOwned(allocator, bytes) };
        try std.testing.expect((try receiver.complete(event, &wake)).published == null);
        try runtime.tryAdmitInflightQuery();
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    cleanup.drainResultQueue(Event, &queue);
    try std.testing.expectEqual(@as(usize, 40), released);
    try std.testing.expectEqual(@as(usize, 0), conn.query_refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), conn.pending_requests.count);
    try std.testing.expectEqual(@as(usize, 0), queue.state().pending);
    try std.testing.expectEqual(@as(usize, 0), queue.state().live);
    try std.testing.expectEqual(@as(usize, 0), runtime.runtime_metrics.inflight_jobs.load(.acquire));
    try std.testing.expect(!failing.has_induced_failure);
}
