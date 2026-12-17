// DNS stream poller initialization releases all allocations on failure.
const std = @import("std");
const wizdns = @import("wizdns");
const stream_acceptor = wizdns.runtime.listener.stream_acceptor;
const stream_runtime = wizdns.runtime.listener.stream_runtime;
const queue = wizdns.runtime.shared_queue;

const Poller = wizdns.internals.ingress.dns_stream.poller_state.Poller(struct {
    pub const has_tls_ctx = false;
    pub const StreamRuntime = stream_runtime.Runtime;
    pub const Dispatcher = struct {};
    pub const Conn = struct {};
    pub const InQueue = queue.Queue(stream_acceptor.AcceptedConnectionJob);
    pub const ResQueue = wizdns.runtime.owner_mailbox.Mailbox(noreturn, noreturn, u8, void);
    pub const MboxEvent = ResQueue.Message;
    pub const Stats = struct {};
    pub const drainIncomingQueue = stream_acceptor.drainAcceptedQueue;
});

fn initializeAndRelease(allocator: std.mem.Allocator) !void {
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 8 };
    var runtime = try stream_runtime.Runtime.init(allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 8 };
    runtime.configureAdmissionBudget(&capacity, 8);
    var dispatcher: struct {} = .{};
    var incoming = try Poller.IncomingStorage.init(allocator, 8);
    defer incoming.deinit();
    var storage = try Poller.ResultStorage.init(allocator, 8);
    defer storage.deinit();
    var poller: Poller = undefined;
    try poller.init(allocator, &runtime, 0, @ptrCast(&dispatcher), "allocation-test", {}, &incoming, &storage);
    defer poller.stop();
    try std.testing.expectEqual(@as(usize, 0), poller.event_backend.loop.object_count);
}

test "DNS stream poller initialization rolls back every failed allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initializeAndRelease, .{});
}
