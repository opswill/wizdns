// Runtime stream runtime tests.

const std = @import("std");
const wizdns = @import("wizdns");

const ConnectionIndex = wizdns.runtime.listener.connection_index.Index;
const stream_runtime = wizdns.runtime.listener.stream_runtime;
const stream_connection = wizdns.runtime.listener.stream_connection;
const stream_poller = wizdns.runtime.listener.stream_poller;
const stream_vtable_runtime = wizdns.runtime.listener.stream_vtable_runtime;
const startup = wizdns.runtime.startup_latch;
const compat_poll = wizdns.platform.compat.poll;
const compat_signal = wizdns.platform.compat.signal;
const compat_socket = wizdns.platform.compat.socket;
const compat_wakeup = wizdns.platform.compat.wakeup;
const dns_resolve = wizdns.platform.compat.dns_resolve;

const FakeConn = struct {
    socket_owned: bool = true,
    all_link: wizdns.runtime.intrusive_list.Link(@This()) = .{},
    closing_link: wizdns.runtime.intrusive_list.Link(@This()) = .{},
    closing_listed: bool = false,
    slot_index: ?usize = null,
    reaped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    state: stream_connection.StreamConnectionState,
    last_close_reason: ?stream_connection.StreamCloseReason = null,
    deinitialized: bool = false,
    pending: bool = false,
};

const FakeCtx = struct {
    allocator: std.mem.Allocator,
    readable_calls: usize = 0,
    writable_calls: usize = 0,
    close_calls: usize = 0,
    deinit_calls: usize = 0,
    force_close_on_read: bool = false,
    force_runtime_close_on_read: bool = false,
    read_interest: ?stream_connection.PollInterest = null,
    write_interest: ?stream_connection.PollInterest = null,
    current_state_after_deinit_calls: usize = 0,
    poller_ptr: ?*anyopaque = null,
};

const Batch = wizdns.internals.runtime.listener.stream_owner.Batch;
const Ready = struct { slot: usize, flags: i16 };

const BackendInfo = struct {
    pub fn info(_: @This()) wizdns.platform.compat.events.BackendInfo {
        return .{ .kind = .poll, .fallback_reason = null, .migrating = false };
    }
};
const BackendLoop = struct { backend: BackendInfo = .{} };

const FakeBackend = struct {
    loop: BackendLoop = .{},
    ready: ?Ready = null,
    wait_calls: usize = 0,
    deadlines: [16]?u64 = @splat(null),
    expired: ?usize = null,
    reject_deadline: bool = false,
    reject_adopt: bool = false,
    connections: [16]?*FakeConn = @splat(null),
    unregister_calls: usize = 0,
    modify_calls: usize = 0,
    interest: i16 = 0,
    pub fn setDeadline(self: *@This(), slot: usize, deadline_ns: ?u64) !void {
        if (self.reject_deadline) return error.DeadlineRegistrationFailed;
        self.deadlines[slot] = deadline_ns;
    }
    pub fn nextExpired(self: *@This()) ?usize {
        const slot = self.expired;
        self.expired = null;
        return slot;
    }
    pub fn adopt(self: *@This(), _: compat_socket.socket_t, conn: *FakeConn) !usize {
        if (self.reject_adopt) return error.RejectedAdoption;
        for (self.connections[1..], 1..) |*entry, slot| {
            if (entry.* != null) continue;
            entry.* = conn;
            return slot;
        }
        return error.CapacityExceeded;
    }
    pub fn connection(self: *@This(), comptime T: type, slot: usize) ?*T {
        return self.connections[slot];
    }
    pub fn modify(self: *@This(), _: compat_socket.socket_t, _: usize, interest: i16) !void {
        self.modify_calls += 1;
        self.interest = interest;
    }
    pub fn unregister(self: *@This(), slot: usize) void {
        self.connections[slot] = null;
        self.deadlines[slot] = null;
        if (self.expired == slot) self.expired = null;
        self.unregister_calls += 1;
    }
    pub fn wait(self: *@This(), _: i32) !Batch {
        self.wait_calls += 1;
        return .{ .control = true, .ready_count = 0 };
    }
    pub fn nextReady(self: *@This()) ?Ready {
        const ready = self.ready;
        self.ready = null;
        return ready;
    }
};

const FakePoller = struct {
    allocator: std.mem.Allocator,
    poller_id: usize = 0,
    runtime: stream_runtime.Runtime,
    connections_index: ConnectionIndex,
    wakeup: compat_wakeup.WakeupSocket,
    event_backend: FakeBackend = .{},
    all_conns: wizdns.runtime.intrusive_list.List(FakeConn, "all_link") = .{},
    closing_wait: wizdns.runtime.intrusive_list.List(FakeConn, "closing_link") = .{},
    stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    stop_after_event: bool = false,
    finished: bool = false,
};

fn initFakePoller(allocator: std.mem.Allocator) !FakePoller {
    const connections = try allocator.create(wizdns.runtime.capacity.Capacity);
    errdefer allocator.destroy(connections);
    connections.* = .{ .limit = 8 };
    var runtime = try stream_runtime.Runtime.init(allocator, .{ .poller_count = 1 }, connections);
    errdefer runtime.deinit();
    return .{
        .allocator = allocator,
        .runtime = runtime,
        .connections_index = ConnectionIndex.initShared(runtime.connection_storage),
        .wakeup = try compat_wakeup.WakeupSocket.init(),
    };
}

fn deinitFakePoller(poller: *FakePoller) void {
    while (poller.all_conns.head) |conn| stream_poller.removeActiveConnection(poller, conn);
    poller.runtime.deinit();
    poller.allocator.destroy(poller.runtime.connections);
    poller.wakeup.deinit();
}

fn destroyFakeConn(poller: *FakePoller, conn: *FakeConn) void {
    stream_poller.removePollSlot(poller, conn);
    stream_poller.removeActiveConnection(poller, conn);
    std.testing.allocator.destroy(conn);
}

fn initFakeConn(ctx: *FakeCtx, sock: compat_socket.socket_t, peer_addr: dns_resolve.Address) !*FakeConn {
    const conn = try ctx.allocator.create(FakeConn);
    conn.* = .{
        .state = .{
            .socket_fd = sock,
            .peer_addr = peer_addr,
            .interest = .readWrite(),
            .deadline_ns = wizdns.platform.compat.time.monotonicNs() + std.time.ns_per_s,
            .closed = false,
        },
    };
    return conn;
}

fn vtableDeinit(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) void {
    const ctx: *FakeCtx = @ptrCast(@alignCast(ctx_ptr));
    const conn: *FakeConn = @ptrCast(@alignCast(conn_ptr));
    ctx.deinit_calls += 1;
    std.debug.assert(!conn.closing_listed and conn.closing_link.prev == null and conn.closing_link.next == null);
    std.debug.assert(conn.all_link.prev == null and conn.all_link.next == null);
    conn.deinitialized = true;
}

fn vtableState(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) stream_connection.StreamConnectionState {
    const ctx: *FakeCtx = @ptrCast(@alignCast(ctx_ptr));
    const conn: *FakeConn = @ptrCast(@alignCast(conn_ptr));
    if (conn.deinitialized) {
        ctx.current_state_after_deinit_calls += 1;
    }
    return conn.state;
}

fn vtableDriveReadable(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) anyerror!void {
    const ctx: *FakeCtx = @ptrCast(@alignCast(ctx_ptr));
    const conn: *FakeConn = @ptrCast(@alignCast(conn_ptr));
    ctx.readable_calls += 1;
    if (ctx.read_interest) |interest| {
        conn.state.interest = interest;
        conn.state.deadline_ns = 100;
    }
    if (ctx.force_runtime_close_on_read) {
        const poller_ptr = ctx.poller_ptr orelse return error.TestExpectedPoller;
        const poller: *FakePoller = @ptrCast(@alignCast(poller_ptr));
        stream_vtable_runtime.closeVTableConnection(FakeConn, poller, "test.stream_runtime", "tcp", fake_vtable, ctx_ptr, conn, .completed, "closed in readable");
        return;
    }
    if (ctx.force_close_on_read) {
        conn.state.closed = true;
        conn.last_close_reason = .completed;
    }
}

fn vtableDriveWritable(ctx_ptr: *anyopaque, conn_ptr: *anyopaque) anyerror!void {
    const ctx: *FakeCtx = @ptrCast(@alignCast(ctx_ptr));
    const conn: *FakeConn = @ptrCast(@alignCast(conn_ptr));
    ctx.writable_calls += 1;
    if (ctx.write_interest) |interest| {
        conn.state.interest = interest;
        conn.state.deadline_ns = 200;
    }
}

fn vtableStartClose(ctx_ptr: *anyopaque, conn_ptr: *anyopaque, reason: stream_connection.StreamCloseReason) void {
    const ctx: *FakeCtx = @ptrCast(@alignCast(ctx_ptr));
    const conn: *FakeConn = @ptrCast(@alignCast(conn_ptr));
    ctx.close_calls += 1;
    conn.state.closed = true;
    conn.last_close_reason = reason;
}

fn vtableDrained(_: *anyopaque, conn_ptr: *anyopaque) bool {
    const conn: *FakeConn = @ptrCast(@alignCast(conn_ptr));
    return conn.state.closed and !conn.pending;
}

const fake_vtable = stream_connection.StreamConnectionVTable{
    .deinit = vtableDeinit,
    .current_state = vtableState,
    .drive_readable = vtableDriveReadable,
    .drive_writable = vtableDriveWritable,
    .start_close = vtableStartClose,
    .is_fully_drained = vtableDrained,
};

fn timeoutReason(_: *FakeConn) stream_connection.StreamCloseReason {
    return .timeout;
}

fn timeoutLabel(_: *FakeConn) []const u8 {
    return "deadline expired";
}

fn driveErrorReason(_: anyerror) stream_connection.StreamCloseReason {
    return .internal_error;
}

test "runtime.stream_stats: cumulative listener counters exceed the 32-bit range" {
    const max = std.math.maxInt(u32);
    var stats: wizdns.internals.ingress.doh.h1_stats.PollerStats = .{
        .base = .{ .accepted = max, .closed = max, .requests_total = max, .close_requests_total = max },
        .requests_keep_alive = max,
    };
    stats.base.noteAccepted(1);
    stats.noteRequest(true);
    stats.base.noteClose(.completed, 1);
    try std.testing.expectEqual(max + 1, stats.base.accepted);
    try std.testing.expectEqual(max + 1, stats.base.closed);
    try std.testing.expectEqual(max + 1, stats.base.requests_total);
    try std.testing.expectEqual(max + 1, stats.base.close_requests_total);
    try std.testing.expectEqual(max + 1, stats.requests_keep_alive);
    try std.testing.expectEqual(1, stats.base.live_peak);
}

test "runtime.stream_stats: ratios preserve hundredths across the full counter range" {
    const ratio = wizdns.runtime.listener.stream_stats.ratioX100;
    const max = std.math.maxInt(u64);
    try std.testing.expectEqual(0, ratio(max, 0));
    try std.testing.expectEqual(166, ratio(5, 3));
    try std.testing.expectEqual(99, ratio(max - 1, max));
    try std.testing.expectEqual(max * 100, ratio(max, 1));
}

test "runtime.stream_runtime: init preserves explicit poller count" {
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    var explicit = try stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 5 }, &connections);
    defer explicit.deinit();
    try std.testing.expectEqual(@as(usize, 5), explicit.config.poller_count);
    try std.testing.expectEqual(@as(usize, 4), explicit.connections.limit);
}

test "runtime.stream_runtime: inflight query admission enforces active budget" {
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
    var runtime = try stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 1 }, &connections);
    defer runtime.deinit();
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 2 };
    runtime.configureAdmissionBudget(&capacity, 0);

    try runtime.tryAdmitInflightQuery();
    try runtime.tryAdmitInflightQuery();
    try std.testing.expectError(error.ListenerAdmissionActiveUnitsExceeded, runtime.tryAdmitInflightQuery());

    runtime.finishInflightQuery();
    try runtime.tryAdmitInflightQuery();

    const snapshot = runtime.runtime_metrics.snapshot(.{});
    try std.testing.expectEqual(@as(usize, 2), snapshot.inflight_jobs);
    try std.testing.expectEqual(@as(u64, 1), snapshot.admission_rejected_ingress_queue);
    runtime.finishInflightQuery();
    runtime.finishInflightQuery();
    try std.testing.expectEqual(@as(usize, 0), capacity.active.load(.acquire));
}

test "runtime.stream_runtime: runSharedPollerLoop records native control notification and dispatches once" {
    var poller = try initFakePoller(std.testing.allocator);
    defer deinitFakePoller(&poller);

    poller.wakeup.trigger();

    const Callbacks = struct {
        fn process(_: *FakePoller) void {}
        fn closeOnStop(_: *FakePoller) void {}
        fn shouldBreak(p: *FakePoller) bool {
            return p.stop_after_event;
        }
        fn timeout(_: *FakePoller, _: u64) i32 {
            return 100;
        }
        fn handle(p: *FakePoller) void {
            p.stop_after_event = true;
        }
        fn finish(p: *FakePoller) void {
            p.finished = true;
        }
    };

    try stream_runtime.runSharedPollerLoop(
        &poller,
        "test.stream_runtime",
        "tcp",
        Callbacks.process,
        Callbacks.closeOnStop,
        Callbacks.shouldBreak,
        Callbacks.timeout,
        Callbacks.handle,
        Callbacks.finish,
    );

    const snapshot = poller.runtime.runtime_metrics.snapshot(.{});
    try std.testing.expect(poller.finished);
    try std.testing.expectEqual(@as(usize, 1), poller.event_backend.wait_calls);
    try std.testing.expectEqual(@as(u64, 1), snapshot.wakeups);
}

test "runtime.stream_runtime: interrupted wait retries before dispatch and finish" {
    const Backend = struct {
        loop: BackendLoop = .{},
        calls: usize = 0,
        pub fn wait(self: *@This(), _: i32) !Batch {
            self.calls += 1;
            if (self.calls == 1) return error.Interrupted;
            return .{ .control = false, .ready_count = 1 };
        }
    };
    const State = struct {
        allocator: std.mem.Allocator = std.testing.allocator,
        poller_id: usize = 0,
        runtime: stream_runtime.Runtime,
        stopping: std.atomic.Value(bool) = .init(false),
        wakeup: compat_wakeup.WakeupSocket,
        event_backend: Backend = .{},
        dispatched: bool = false,
        finished: bool = false,
        fn process(_: *@This()) void {}
        fn close(_: *@This()) void {}
        fn done(self: *@This()) bool {
            return self.dispatched;
        }
        fn timeout(_: *@This(), _: u64) i32 {
            return 0;
        }
        fn handle(self: *@This()) void {
            self.dispatched = true;
        }
        fn finish(self: *@This()) void {
            self.finished = true;
        }
    };
    try compat_signal.init();
    defer compat_signal.deinit();
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    var state: State = blk: {
        var runtime = try stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 1 }, &connections);
        errdefer runtime.deinit();
        break :blk .{ .runtime = runtime, .wakeup = try compat_wakeup.WakeupSocket.init() };
    };
    defer state.wakeup.deinit();
    defer state.runtime.deinit();
    try stream_runtime.runSharedPollerLoop(&state, "test.stream_runtime", "tcp", State.process, State.close, State.done, State.timeout, State.handle, State.finish);
    try std.testing.expectEqual(@as(usize, 2), state.event_backend.calls);
    try std.testing.expect(state.finished);
    try std.testing.expect(!state.stopping.load(.acquire));
    try std.testing.expect(!compat_signal.hasFailure());
}

test "runtime.stream_runtime: vtable helpers register drive and expire connections" {
    var poller = try initFakePoller(std.testing.allocator);
    defer deinitFakePoller(&poller);

    var ctx = FakeCtx{ .allocator = std.testing.allocator };
    const peer_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5300);
    const conn = try initFakeConn(&ctx, @as(compat_socket.socket_t, 41), peer_addr);
    defer destroyFakeConn(&poller, conn);

    try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn);
    try std.testing.expectEqual(@as(?usize, 1), conn.slot_index);
    try std.testing.expectEqual(conn.state.deadline_ns, poller.event_backend.deadlines[1]);

    poller.event_backend.ready = .{ .slot = 1, .flags = @intCast(compat_poll.POLL.IN | compat_poll.POLL.OUT) };
    stream_vtable_runtime.handleAllVTablePollEvents(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, driveErrorReason);
    try std.testing.expectEqual(@as(usize, 1), ctx.readable_calls);
    try std.testing.expectEqual(@as(usize, 1), ctx.writable_calls);

    conn.state.deadline_ns = wizdns.platform.compat.time.monotonicNs() - std.time.ns_per_ms;
    poller.event_backend.expired = conn.slot_index;
    stream_vtable_runtime.expireVTableDeadlines(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, wizdns.platform.compat.time.monotonicNs(), timeoutReason, timeoutLabel);

    try std.testing.expectEqual(@as(usize, 1), ctx.close_calls);
    try std.testing.expectEqual(@as(usize, 1), ctx.deinit_calls);
    try std.testing.expect(conn.reaped.load(.acquire));
    try std.testing.expectEqual(stream_connection.StreamCloseReason.timeout, conn.last_close_reason.?);
}

test "runtime.stream_runtime: refreshing or clearing deadline suppresses already delivered expiry" {
    for ([_]?u64{ 1000, null }) |new_deadline| {
        var poller = try initFakePoller(std.testing.allocator);
        defer deinitFakePoller(&poller);
        var ctx = FakeCtx{ .allocator = std.testing.allocator };
        const peer = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5300);
        const conn = try initFakeConn(&ctx, 41, peer);
        defer destroyFakeConn(&poller, conn);
        conn.state.deadline_ns = 100;
        try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn);
        poller.event_backend.expired = conn.slot_index;
        conn.state.deadline_ns = new_deadline;
        try stream_vtable_runtime.refreshVTablePollRegistration(FakeConn, &poller, fake_vtable, &ctx, conn);
        stream_vtable_runtime.expireVTableDeadlines(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, 200, timeoutReason, timeoutLabel);
        try std.testing.expectEqual(new_deadline, poller.event_backend.deadlines[1]);
        try std.testing.expectEqual(@as(usize, 0), ctx.close_calls);
        try std.testing.expect(!conn.deinitialized);
        try std.testing.expectEqual(@as(?usize, null), poller.event_backend.nextExpired());
        stream_vtable_runtime.closeVTableConnection(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, conn, .stopping, "shutdown");
        try std.testing.expectEqual(@as(?u64, null), poller.event_backend.deadlines[1]);
    }
}

test "runtime.stream_runtime: vtable registration rolls back when owner rejects deadline" {
    var poller = try initFakePoller(std.testing.allocator);
    defer deinitFakePoller(&poller);

    var ctx = FakeCtx{ .allocator = std.testing.allocator };
    const peer_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5304);
    const conn = try initFakeConn(&ctx, @as(compat_socket.socket_t, 63), peer_addr);
    defer destroyFakeConn(&poller, conn);

    poller.event_backend.reject_deadline = true;
    try std.testing.expectError(error.DeadlineRegistrationFailed, stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn));
    try std.testing.expectEqual(@as(usize, 0), poller.all_conns.len);
    try std.testing.expectEqual(@as(?usize, null), conn.slot_index);
    try std.testing.expectEqual(@as(usize, 1), poller.event_backend.unregister_calls);
    try std.testing.expectEqual(@as(?u64, null), poller.event_backend.deadlines[1]);
    try std.testing.expect(!conn.socket_owned);
    try std.testing.expectEqual(@as(usize, 0), poller.runtime.runtime_metrics.snapshot(.{}).active_units);
}

test "runtime.stream_runtime: native adoption failure leaves topology unchanged" {
    var poller = try initFakePoller(std.testing.allocator);
    defer deinitFakePoller(&poller);

    var ctx = FakeCtx{ .allocator = std.testing.allocator };
    const peer_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5305);
    const conn = try initFakeConn(&ctx, @as(compat_socket.socket_t, 64), peer_addr);
    defer destroyFakeConn(&poller, conn);

    poller.event_backend.reject_adopt = true;

    try std.testing.expectError(error.RejectedAdoption, stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn));
    try std.testing.expectEqual(@as(usize, 0), poller.all_conns.len);
    try std.testing.expectEqual(@as(?usize, null), conn.slot_index);
    try std.testing.expectEqual(@as(usize, 0), poller.runtime.runtime_metrics.snapshot(.{}).active_units);
}

test "runtime.stream_runtime: handle poll hup and close-all drain open connections" {
    var poller = try initFakePoller(std.testing.allocator);
    defer deinitFakePoller(&poller);

    var ctx = FakeCtx{ .allocator = std.testing.allocator };
    const peer_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5301);
    const conn1 = try initFakeConn(&ctx, @as(compat_socket.socket_t, 51), peer_addr);
    const conn2 = try initFakeConn(&ctx, @as(compat_socket.socket_t, 52), peer_addr);
    defer std.testing.allocator.destroy(conn1);
    defer std.testing.allocator.destroy(conn2);

    try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn1);
    try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn2);

    stream_vtable_runtime.handleVTablePollEvent(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, conn1, @intCast(compat_poll.POLL.HUP), driveErrorReason);
    try std.testing.expectEqual(stream_connection.StreamCloseReason.peer_hup, conn1.last_close_reason.?);

    stream_vtable_runtime.closeAllOpenVTableConnections(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, .stopping, "shutdown");
    try std.testing.expectEqual(stream_connection.StreamCloseReason.stopping, conn2.last_close_reason.?);
    try std.testing.expect(ctx.close_calls >= 2);
}

test "runtime.stream_runtime: handle poll event skips writable after readable closed connection" {
    var poller = try initFakePoller(std.testing.allocator);
    defer deinitFakePoller(&poller);

    var ctx = FakeCtx{ .allocator = std.testing.allocator, .force_runtime_close_on_read = true, .poller_ptr = @ptrCast(&poller) };
    const peer_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5302);
    const conn = try initFakeConn(&ctx, @as(compat_socket.socket_t, 61), peer_addr);
    defer destroyFakeConn(&poller, conn);

    try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn);
    stream_vtable_runtime.handleVTablePollEvent(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, conn, @intCast(compat_poll.POLL.IN | compat_poll.POLL.OUT), driveErrorReason);

    try std.testing.expectEqual(@as(usize, 1), ctx.readable_calls);
    try std.testing.expectEqual(@as(usize, 0), ctx.writable_calls);
    try std.testing.expect(conn.reaped.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), ctx.current_state_after_deinit_calls);
}

test "runtime.stream_runtime: closed connection cancels owner deadline without accessing deinitialized state" {
    var poller = try initFakePoller(std.testing.allocator);
    defer deinitFakePoller(&poller);

    var ctx = FakeCtx{ .allocator = std.testing.allocator };
    const peer_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5303);
    const conn = try initFakeConn(&ctx, @as(compat_socket.socket_t, 62), peer_addr);
    defer destroyFakeConn(&poller, conn);

    try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn);
    stream_vtable_runtime.closeVTableConnection(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, conn, .completed, "unit close");

    try std.testing.expectEqual(@as(?u64, null), poller.event_backend.deadlines[1]);
    stream_vtable_runtime.expireVTableDeadlines(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, wizdns.platform.compat.time.monotonicNs(), timeoutReason, timeoutLabel);
    try std.testing.expectEqual(@as(usize, 0), ctx.current_state_after_deinit_calls);
}

test "runtime.stream_runtime: runPollerPoolRuntime reports ready and stops on signal" {
    const Shared = struct {
        const Worker = struct {
            pub fn start(_: *@This()) !void {}
            pub fn stop(_: *@This()) void {}
            pub fn submitIncoming(_: *@This(), _: anytype) error{ QueueFull, QueueBudgetExceeded }!void {}
        };

        started: bool = false,
        detached: usize = 0,
        stopped: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        failed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        worker_storage: [1]Worker = .{.{}},
    };

    const FakePool = struct {
        allocator: std.mem.Allocator = std.heap.page_allocator,
        pollers: []Shared.Worker = &[_]Shared.Worker{},
        rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        shared: *Shared,

        const QueueStatsPair = struct {
            ingress: wizdns.runtime.metrics.QueueMetrics = .{},
        };

        pub fn stop(self: *@This()) void {
            _ = self.shared.stopped.fetchAdd(1, .monotonic);
        }

        pub fn queueStats(_: *@This()) QueueStatsPair {
            return .{};
        }
    };

    const Init = struct {
        shared: *Shared,

        pub fn beforeStop(self: @This()) void {
            self.shared.detached += 1;
        }

        fn apply(pool: *FakePool, init: @This()) !void {
            pool.* = .{ .shared = init.shared, .pollers = &init.shared.worker_storage };
            init.shared.started = true;
        }
    };

    const Runner = struct {
        fn run(latch: *startup.StartupLatch, shared: *Shared) void {
            var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 4 };
            var runtime = stream_runtime.Runtime.init(std.heap.page_allocator, .{ .poller_count = 1 }, &connections) catch {
                shared.failed.store(true, .release);
                latch.markFailed();
                return;
            };
            defer runtime.deinit();
            const addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
            stream_runtime.runPollerPoolRuntime(FakePool, &runtime, "test.stream_runtime", "tcp", addr, "listener", latch, Init{ .shared = shared }, Init.apply) catch {
                shared.failed.store(true, .release);
            };
        }
    };

    try compat_signal.init();
    defer compat_signal.deinit();

    var latch = try startup.StartupLatch.init();
    defer latch.deinit();

    var shared = Shared{};
    const thread = try std.Thread.spawn(.{}, Runner.run, .{ &latch, &shared });
    var joined = false;
    defer if (!joined) {
        compat_signal.requestStop();
        thread.join();
    };
    try latch.waitForCount(1, 1000);
    compat_signal.requestStop();
    thread.join();
    joined = true;

    try std.testing.expect(shared.started);
    try std.testing.expectEqual(1, shared.detached);
    try std.testing.expect(!shared.failed.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), shared.stopped.load(.monotonic));
}

test "runtime.stream_runtime: closing wait retains pending connections until finalization" {
    for ([_]bool{ false, true }) |pending| {
        var poller = try initFakePoller(std.testing.allocator);
        defer deinitFakePoller(&poller);
        var ctx = FakeCtx{ .allocator = std.testing.allocator };
        const peer = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5304);
        const conn = try initFakeConn(&ctx, 65, peer);
        defer destroyFakeConn(&poller, conn);
        conn.pending = pending;
        try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn);
        poller.closing_wait.push(conn);
        conn.closing_listed = true;
        stream_vtable_runtime.closeVTableConnection(FakeConn, &poller, "test.stream_runtime", "h2", fake_vtable, &ctx, conn, .stopping, "shutdown");
        try std.testing.expectEqual(@as(usize, @intFromBool(pending)), poller.closing_wait.len);
        try std.testing.expectEqual(!pending, conn.deinitialized);
        try std.testing.expectEqual(@as(usize, 0), ctx.current_state_after_deinit_calls);
        if (pending) {
            conn.pending = false;
            stream_vtable_runtime.finalizeVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn);
            try std.testing.expectEqual(0, poller.closing_wait.len);
            try std.testing.expect(conn.deinitialized);
        }
    }
}

test "runtime.stream_runtime: combined readiness publishes final interest and deadline" {
    for ([_]bool{ false, true }) |write_after_read| {
        var poller = try initFakePoller(std.testing.allocator);
        defer deinitFakePoller(&poller);
        var ctx = FakeCtx{
            .allocator = std.testing.allocator,
            .read_interest = if (write_after_read) .writable() else .readable(),
            .write_interest = .readable(),
        };
        const peer = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 5306);
        const conn = try initFakeConn(&ctx, 66, peer);
        defer destroyFakeConn(&poller, conn);
        try stream_vtable_runtime.appendVTableConnection(FakeConn, &poller, fake_vtable, &ctx, conn);
        const slot = conn.slot_index.?;
        poller.event_backend.modify_calls = 0;

        stream_vtable_runtime.handleVTablePollEvent(FakeConn, &poller, "test.stream_runtime", "tcp", fake_vtable, &ctx, conn, @intCast(compat_poll.POLL.IN | compat_poll.POLL.OUT), driveErrorReason);

        try std.testing.expectEqual(@as(usize, 1), ctx.readable_calls);
        try std.testing.expectEqual(@as(usize, @intFromBool(write_after_read)), ctx.writable_calls);
        try std.testing.expectEqual(@as(i16, @intCast(compat_poll.POLL.IN)), poller.event_backend.interest);
        try std.testing.expectEqual(@as(?u64, if (write_after_read) 200 else 100), poller.event_backend.deadlines[slot]);
        try std.testing.expectEqual(@as(usize, 1), poller.event_backend.modify_calls);
        try std.testing.expectEqual(@as(usize, 0), ctx.current_state_after_deinit_calls);
    }
}

test "runtime.stream_runtime: accepted connections reserve capacity before poller registration" {
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    var runtime = try stream_runtime.Runtime.init(std.testing.allocator, .{ .poller_count = 8 }, &connections);
    defer runtime.deinit();
    try runtime.tryAdmitAcceptedConnection();
    try std.testing.expectEqual(@as(usize, 0), runtime.runtime_metrics.active_units.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), runtime.snapshot(.{}).active_units);
    try std.testing.expectError(error.ListenerAdmissionActiveUnitsExceeded, runtime.tryAdmitAcceptedConnection());
    runtime.connections.release();
    try runtime.tryAdmitAcceptedConnection();
    runtime.connections.release();
}

fn sharedObjectRuntime(allocator: std.mem.Allocator) !void {
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 2 };
    var runtime = try stream_runtime.Runtime.init(allocator, .{ .poller_count = 3 }, &connections);
    defer runtime.deinit();
    try std.testing.expectEqual(7, runtime.owner_storage.columns.len);
    try std.testing.expectEqual(5, runtime.connection_storage.slots.len);
}

test "runtime.stream_runtime: shared object preparation rolls back every allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, sharedObjectRuntime, .{});
}
