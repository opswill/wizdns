// The actual QUIC owner loop drains bounded batches, gates late send errors and retires only after completions.
const std = @import("std");
const wizdns = @import("wizdns");
const ti = wizdns.internals;
const mechanism = ti.ingress.quic.connection_owner;
const Mailbox = ti.ingress.quic.result_mailbox.Mailbox;
const SendQueue = ti.ingress.quic.send_queue.Queue;
const Lease = ti.ingress.quic.connection_routes.Lease;
const Capacity = wizdns.runtime.capacity.Capacity;
const Routes = ti.ingress.quic.connection_routes.Routes(Connection);
const Runtime = ti.runtime.listener.datagram_runtime.Runtime;
const Retirement = ti.runtime.listener.datagram_retirement.Queue(Connection);
const List = wizdns.runtime.intrusive_list.List(Connection, "dirty_link");
const Stats = struct { accepted: usize = 0, requests_total: usize = 0, destroyed: usize = 0, closed: usize = 0, packet_before_timer: bool = false };
const Connection = struct {
    routes: *Routes,
    route: Lease,
    stats: *Stats,
    dirty_conns: *List,
    closed: bool = false,
    pending_jobs: std.atomic.Value(u32) = .init(0),
    dirty_queued: bool = false,
    dirty_link: wizdns.runtime.intrusive_list.Link(@This()) = .{},
    deadline_link: wizdns.runtime.intrusive_deadline_queue.Node(@This()) = .{},
    write_wait_queued: bool = false,
    write_wait_prev: ?*@This() = null,
    write_wait_next: ?*@This() = null,
    pending_packet: ti.transport.quic.runtime.PendingPacket = .{},
    retirement_next: ?*@This() = null,
    retirement_queue: ?*Retirement,
    conn: *wizdns.platform.bindings.quic.Connection = undefined,
    pub fn markClosed(self: *@This()) void {
        if (self.closed) return;
        self.closed = true;
        self.stats.closed += 1;
        self.retirement_queue.?.append(self);
    }
    pub fn requestFlush(self: *@This()) void {
        ti.ingress.quic.connection_loop.requestFlush(self);
    }
};
const Context = struct { results: *Mailbox, sender: *SendQueue.Endpoint, stats: *Stats };
const Conn = Connection;
const Connections = Routes;
const Counters = Stats;
const Parameters = struct {
    pub const scope = "test.quic.owner";
    pub const Connection = Conn;
    pub const Routes = Connections;
    pub const LoopCtx = Context;
    pub const ResultCtx = struct {};
    pub const ListenerStats = Counters;
    pub const MailboxEvent = Mailbox.Message;
    pub fn processInboundPacket(ctx: *const Context, _: *Connections.Owner, _: Lease, _: *usize, _: wizdns.platform.compat.socket.sockaddr_storage, _: wizdns.platform.compat.socket.socklen_t, _: []const u8) void {
        ctx.stats.requests_total += 1;
    }
    pub fn processResults(batch: []Mailbox.Message) void {
        for (batch) |message| {
            const conn: *Conn = @ptrCast(@alignCast(message.payload.terminal.conn));
            _ = conn.pending_jobs.fetchSub(1, .acq_rel);
        }
    }
    pub fn flushConnection(conn: *Conn) void {
        conn.stats.packet_before_timer = conn.stats.requests_total != 0;
        conn.markClosed();
    }
    pub fn deinitConnection(conn: *Conn) void {
        std.debug.assert(!conn.dirty_queued and !conn.write_wait_queued and conn.pending_jobs.load(.acquire) == 0);
        conn.routes.retire(conn.route) catch unreachable;
        conn.routes.release(conn.route) catch unreachable;
        conn.stats.destroyed += 1;
    }
};
const Worker = mechanism.Owner(Parameters);
const Mode = enum { deadline, shutdown, stale, batches, completions, terminal };
fn run(mode: Mode) !void {
    const a = std.testing.allocator;
    var queries: Capacity = .{ .limit = 257 };
    var connections: Capacity = .{ .limit = 1 };
    var runtime = Runtime.init(a, &connections);
    runtime.configureAdmissionBudget(&queries, 514);
    var waker = try mechanism.Loop.init(a, 1, 1);
    defer waker.deinit();
    var pool = try mechanism.Pool.init(a, 257);
    defer pool.deinit();
    var input = try mechanism.Packets.init(a, 257, try wizdns.runtime.owner_mailbox.nextIncarnation());
    defer input.deinit();
    var results = try Mailbox.init(a, 257, try wizdns.runtime.owner_mailbox.nextIncarnation());
    defer results.deinit();
    const output = try SendQueue.create(a, 257, 1);
    defer output.destroy();
    const routes = try Routes.create(a, &connections, 1);
    defer routes.destroy();
    var owner: Worker = undefined;
    var notifications: ti.runtime.listener.datagram_socket.ReceiveNotifications = .{};
    try owner.prepare(a, &input, &pool, &runtime, &routes.owners[0], &waker, &notifications, false);
    defer owner.deinit();
    owner.result_ctx = .{};
    owner.ctx = .{ .results = &results, .sender = &output.endpoints[0], .stats = &owner.stats };
    const key = ti.transport.quic.runtime.CidKey.fromCid(.{ .datalen = 1, .data = @splat(1) });
    const reservation = try routes.reserve(0, key);
    var conn: Conn = .{ .routes = routes, .route = reservation.lease, .stats = &owner.stats, .dirty_conns = &owner.dirty, .retirement_queue = &owner.retirements };
    try routes.commit(conn.route, &conn, key);
    owner.active = 1;
    const remote = wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1);
    if (mode == .terminal) {
        conn.markClosed();
        conn.pending_packet.len = 1;
        owner.writes.update(&conn);
        owner.process();
        try std.testing.expectEqual(0, owner.stats.destroyed);
        try std.testing.expect(conn.pending_packet.hasPending() and conn.write_wait_queued);
    } else if (mode == .deadline or mode == .batches) {
        const count: usize = if (mode == .batches) 257 else 1;
        for (0..count) |_| {
            const packet = pool.acquire().?;
            packet.* = .{ .route = conn.route, .remote = remote.storage, .remote_len = remote.len };
            _ = try input.submit(packet, &waker);
        }
        if (mode == .deadline) owner.deadlines.update(&conn, 0);
        owner.process();
        if (mode == .deadline) {
            try std.testing.expect(owner.stats.packet_before_timer);
            try std.testing.expectEqual(1, owner.stats.destroyed);
            try std.testing.expect(owner.deadlines.nextExpiry() == null);
        } else {
            try std.testing.expectEqual(64, owner.stats.requests_total);
            try std.testing.expectEqual(0, owner.timeout());
            for (0..4) |_| owner.process();
            try std.testing.expectEqual(257, owner.stats.requests_total);
        }
    } else if (mode == .completions) {
        conn.pending_jobs.store(257, .release);
        for (0..257) |_| {
            var receiver = try results.reserveReceiver();
            _ = try receiver.complete(.{ .conn = &conn, .stream_id = 0, .request_id = @splat(0) }, &waker);
            receiver.deinit();
        }
        owner.process();
        try std.testing.expectEqual(193, conn.pending_jobs.load(.acquire));
        try std.testing.expectEqual(0, owner.timeout());
        for (0..4) |_| owner.process();
        try std.testing.expectEqual(0, conn.pending_jobs.load(.acquire));
    } else {
        conn.pending_jobs.store(1, .release);
        owner.deadlines.update(&conn, wizdns.platform.compat.time.monotonicNs() + 60 * std.time.ns_per_s);
        try std.testing.expect(try output.endpoints[0].send(conn.route, &remote.storage, remote.len, "owned bytes"));
        _ = output.next().?;
        if (mode == .stale) {
            conn.markClosed();
            conn.pending_jobs.store(0, .release);
            owner.process();
            try std.testing.expectEqual(1, owner.stats.destroyed);
            conn.route = (try routes.reserve(0, key)).lease;
            conn.closed = false;
            conn.retirement_queue = &owner.retirements;
            try routes.commit(conn.route, &conn, key);
            owner.active = 1;
        }
        output.finish(error.NetworkUnreachable);
        owner.process();
        if (mode == .stale) {
            try std.testing.expect(!conn.closed);
            try std.testing.expectEqual(1, owner.stats.closed);
        } else {
            try std.testing.expect(conn.closed);
            try std.testing.expectEqual(0, owner.stats.destroyed);
            owner.requestStop();
            owner.process();
            try std.testing.expect(!owner.done.load(.acquire));
            try std.testing.expect(owner.deadlines.nextExpiry() == null);
            try std.testing.expectEqual(-1, owner.timeout());
            var receiver = try results.reserveReceiver();
            _ = try receiver.complete(.{ .conn = &conn, .stream_id = 0, .request_id = @splat(0) }, &waker);
            receiver.deinit();
            owner.process();
        }
    }
    owner.requestStop();
    owner.process();
    try std.testing.expect(owner.done.load(.acquire));
    try std.testing.expectEqual(if (mode == .stale) @as(usize, 2) else 1, owner.stats.destroyed);
    try std.testing.expectEqual(0, connections.active.load(.acquire));
    try std.testing.expectEqual(0, output.usedCount());
}
test "QUIC owner: queued ingress runs before due timers and retirement completes before sleeping" {
    try run(.deadline);
}
test "QUIC owner: send failure closes once and shutdown retains the connection through its last upstream completion" {
    try run(.shutdown);
}
test "QUIC owner: late send failure cannot close a reused connection slot" {
    try run(.stale);
}
test "QUIC owner: partial input batches remain local runnable work" {
    try run(.batches);
}

test "QUIC owner: partial completion batches remain local runnable work" {
    try run(.completions);
}

test "QUIC owner: shutdown discards a blocked terminal packet before retiring its connection" {
    try run(.terminal);
}

test "QUIC owner: cumulative counters exceed the 32-bit range" {
    var stats: mechanism.ListenerStats = .{
        .accepted = std.math.maxInt(u32),
        .requests_total = std.math.maxInt(u32),
    };
    stats.accepted += 1;
    stats.requests_total += 1;
    try std.testing.expectEqual(1 << 32, stats.accepted);
    try std.testing.expectEqual(1 << 32, stats.requests_total);
}
