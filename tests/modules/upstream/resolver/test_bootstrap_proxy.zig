// Upstream bootstrap proxy tests.

const std = @import("std");
const upstream_plan = @import("wizdns").internals.app.upstream_plan;
const lane_fixture = @import("../../../support/upstream/runtime_lane.zig");
const RuntimeControls = @import("../../../support/upstream/runtime_controls.zig").RuntimeControls;
const async_query = @import("../../../support/dns/async_query.zig");
const upstream_blocking = @import("../../../support/dns/upstream_blocking.zig");
const wizdns = @import("wizdns");
const ti = @import("wizdns").internals;

const config = wizdns.config;
const dns = wizdns.wire.dns;
const query_operation = wizdns.query.operation;
const upstreams = wizdns.upstream;
const socket = wizdns.platform.compat.socket;
const net = wizdns.platform.compat.net;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const compat_poll = wizdns.platform.compat.poll;
const compat_signal = wizdns.platform.compat.signal;
const compat_time = wizdns.platform.compat.time;
const compat_wakeup = wizdns.platform.compat.wakeup;
const runtime_limits = wizdns.runtime.limits;
const client = wizdns.internals.outbound.dns_client;
const test_client = ti.outbound.dns_client;
const resolver_internals = ti.upstream.resolver;
const tcp_client = ti.outbound.dns_client.tcp;
const test_dns_resolve = wizdns.platform.compat.dns_resolve;
const buildDnsQuery = @import("../../../support/dns/dns_helpers.zig").buildDnsQuery;

test "upstream resolver: IP proxy retains bootstrap resolver for UDP relay names" {
    const TestResolver = struct {
        fn resolve(_: *anyopaque, _: []const u8, port: u16, _: std.mem.Allocator) anyerror!dns_resolve.Address {
            return dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
        }
    };

    var context: u8 = 0;
    const bootstrap_resolver = ti.transport.socks5.ProxyAddressResolver{
        .ptr = &context,
        .vtable = &.{ .resolve = TestResolver.resolve },
    };
    const derived = try resolver_internals.init_config.derive(
        "proxied-udp",
        "udp",
        "1.1.1.1",
        53,
        null,
        .{ .address = "127.0.0.1", .port = 1080 },
        bootstrap_resolver,
        1000,
    );

    try std.testing.expect(derived.protocol_config.proxy.?.resolver != null);
}

fn sendAllTcp(fd: socket.socket_t, data: []const u8) !void {
    const deadline = net.makeDeadlineNs(1000);
    var off: usize = 0;
    while (off < data.len) {
        try net.waitSocketUntil(fd, @intCast(compat_poll.POLL.OUT), deadline);
        const n = net.send(fd, data[off..], 0) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            else => return err,
        };
        if (n == 0) return error.ConnectionClosed;
        off += n;
    }
}

fn recvExactTcp(fd: socket.socket_t, buf: []u8) !void {
    const deadline = net.makeDeadlineNs(1000);
    var off: usize = 0;
    while (off < buf.len) {
        try net.waitSocketUntil(fd, @intCast(compat_poll.POLL.IN), deadline);
        const n = net.recv(fd, buf[off..], 0) catch |err| switch (err) {
            error.WouldBlock => continue,
            error.Interrupted => continue,
            else => return err,
        };
        if (n == 0) return error.ConnectionClosed;
        off += n;
    }
}

fn waitForPeerClose(driver: test_client.async_driver.AsyncDriver, timeout_ms: u32) !void {
    const deadline = compat_time.monotonicNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
    while (compat_time.monotonicNs() < deadline) {
        const fd_info = driver.pollFd() orelse return;
        var pfds = [_]compat_poll.pollfd{.{
            .fd = fd_info.fd,
            .events = @intCast(compat_poll.POLL.IN),
            .revents = 0,
        }};
        const count = try compat_poll.poll(&pfds, 10);
        if (count != 0 and pfds[0].revents != 0) return;
    }
    return error.PeerCloseTimeout;
}

const FailingTcpUpstreamServer = struct {
    listen_fd: ?socket.socket_t = null,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    close_after_first_response: bool = false,
    port: u16 = 0,
    accepted_connections: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    handled_queries: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    fn init(self: *@This(), requested_port: u16) !void {
        if (self.thread != null or self.listen_fd != null) return error.AlreadyRunning;
        errdefer self.port = 0;
        self.stop.store(false, .seq_cst);
        self.accepted_connections.store(0, .seq_cst);
        self.handled_queries.store(0, .seq_cst);

        const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
        errdefer socket.close(fd);

        var bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, requested_port);
        try socket.bind(fd, bind_addr.sockaddrConst(), bind_addr.getOsSockLen());
        try socket.listen(fd, 16);

        var got: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
        try socket.getsockname(fd, got.sockaddrMut(), &got.len);
        self.port = got.getPort();

        self.listen_fd = fd;
        errdefer self.listen_fd = null;
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn deinit(self: *@This()) void {
        self.stop.store(true, .seq_cst);
        if (self.thread) |t| t.join();
        self.thread = null;
        if (self.listen_fd) |fd| socket.close(fd);
        self.listen_fd = null;
    }

    fn run(self: *@This()) void {
        const allocator = std.heap.c_allocator;

        while (!self.stop.load(.seq_cst)) {
            var src: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
            var src_len: socket.socklen_t = src.getOsSockLen();

            const conn = socket.accept(self.listen_fd.?, src.sockaddrMut(), &src_len) catch |err| switch (err) {
                error.WouldBlock => {
                    wizdns.platform.compat.time.sleepNs(10 * std.time.ns_per_ms);
                    continue;
                },
                error.Interrupted => continue,
                else => return,
            };

            _ = self.accepted_connections.fetchAdd(1, .seq_cst);
            handleConnection(self, conn, allocator);
        }
    }

    fn handleConnection(self: *@This(), conn: socket.socket_t, allocator: std.mem.Allocator) void {
        defer socket.close(conn);

        socket.setNonBlocking(conn, true) catch return;

        var query_index: usize = 0;
        while (!self.stop.load(.seq_cst)) : (query_index += 1) {
            var len_buf: [2]u8 = undefined;
            recvExactTcp(conn, len_buf[0..]) catch return;

            const qlen: usize = std.mem.readInt(u16, len_buf[0..2], .big);
            if (qlen == 0) return;

            const q = allocator.alloc(u8, qlen) catch return;
            defer allocator.free(q);
            recvExactTcp(conn, q) catch return;

            _ = self.handled_queries.fetchAdd(1, .seq_cst);

            if (query_index > 0) {
                // 中文说明：同一连接上的第二次查询故意不返回响应，直接关闭连接，
                // 用来模拟“复用旧连接时才暴露出来的上游断连/失效”场景。
                return;
            }

            const resp_payload = dns.buildRejectResponse(q, 0, allocator) catch return;
            defer allocator.free(resp_payload);

            const out = allocator.alloc(u8, 2 + resp_payload.len) catch return;
            defer allocator.free(out);

            std.mem.writeInt(u16, out[0..2], @intCast(resp_payload.len), .big);
            @memcpy(out[2..], resp_payload);
            _ = sendAllTcp(conn, out) catch return;
            if (self.close_after_first_response) return;
        }
    }
};

fn buildBootstrapResponse(allocator: std.mem.Allocator, question: []const u8, answers: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var header: [12]u8 = undefined;
    std.mem.writeInt(u16, header[0..2], 0, .big);
    std.mem.writeInt(u16, header[2..4], 0x8180, .big);
    std.mem.writeInt(u16, header[4..6], 1, .big);
    std.mem.writeInt(u16, header[6..8], @intCast(answers.len), .big);
    std.mem.writeInt(u16, header[8..10], 0, .big);
    std.mem.writeInt(u16, header[10..12], 0, .big);
    try out.appendSlice(allocator, &header);
    try out.appendSlice(allocator, question);

    for (answers) |answer| {
        try out.appendSlice(allocator, &[_]u8{ 0xC0, 0x0C });

        const literal = try wizdns.platform.compat.dns_resolve.parseIpLiteralBytes(answer);
        switch (literal) {
            .ip4 => |bytes| {
                var rr_head: [10]u8 = undefined;
                std.mem.writeInt(u16, rr_head[0..2], 1, .big);
                std.mem.writeInt(u16, rr_head[2..4], 1, .big);
                std.mem.writeInt(u32, rr_head[4..8], 60, .big);
                std.mem.writeInt(u16, rr_head[8..10], 4, .big);
                try out.appendSlice(allocator, &rr_head);
                try out.appendSlice(allocator, &bytes);
            },
            .ip6 => |bytes| {
                var rr_head: [10]u8 = undefined;
                std.mem.writeInt(u16, rr_head[0..2], 28, .big);
                std.mem.writeInt(u16, rr_head[2..4], 1, .big);
                std.mem.writeInt(u32, rr_head[4..8], 60, .big);
                std.mem.writeInt(u16, rr_head[8..10], 16, .big);
                try out.appendSlice(allocator, &rr_head);
                try out.appendSlice(allocator, &bytes);
            },
        }
    }

    return try out.toOwnedSlice(allocator);
}

const async_driver_mod = wizdns.internals.outbound.dns_client.async_driver;
const internal_async_driver_mod = test_client.async_driver;

fn bootstrapResponseOwnership(allocator: std.mem.Allocator) !void {
    var body_allocator = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var driver = FakeBootstrapAsyncDriver{
        .allocator = body_allocator.allocator(),
        .expect_name = "ownership.test",
        .answers_a = &.{"127.0.0.1"},
    };
    const packet = try buildDnsQuery(std.testing.allocator, 0, "ownership.test", 1);
    defer std.testing.allocator.free(packet);
    try driver.asDriver().submit(.{ .token = 1, .request_id = @splat('O'), .dns_query = packet, .deadline_ns = 1 }, allocator);
    var out: std.ArrayList(async_driver_mod.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    try driver.asDriver().onEvent(0, .{}, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    if (out.items[0].err) |err| return err;
    out.items[0].body.deinit();
    try std.testing.expectEqual(body_allocator.allocated_bytes, body_allocator.freed_bytes);
}

test "upstream fixture: bootstrap response keeps its allocator and rolls back failed publication" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, bootstrapResponseOwnership, .{});
}

fn multiplexResponseOwnership(allocator: std.mem.Allocator) !void {
    var query_allocator = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var driver = FakeMultiplexAsyncDriver{};
    defer driver.asDriver().deinit();
    const packet = try buildDnsQuery(std.testing.allocator, 0, "ownership.test", 1);
    defer std.testing.allocator.free(packet);
    try driver.asDriver().submit(.{ .token = 1, .request_id = @splat('O'), .dns_query = packet, .deadline_ns = 1 }, query_allocator.allocator());
    var out: std.ArrayList(async_driver_mod.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    const result = driver.asDriver().onEvent(std.math.maxInt(u64), .{}, allocator, &out);
    try std.testing.expectEqual(query_allocator.allocated_bytes, query_allocator.freed_bytes);
    try result;
}

test "upstream fixture: multiplex response failure releases the removed pending query" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, multiplexResponseOwnership, .{});
}

/// FakeBootstrapAsyncDriver：专用于测试 bootstrap proxy 地址解析逻辑。
/// onEvent() 中解析 DNS 查询，根据 qtype 返回预设的 A/AAAA 答案。
const FakeBootstrapAsyncDriver = struct {
    allocator: std.mem.Allocator,
    expect_name: []const u8,
    queries: [2]u16 = .{ 0, 0 },
    query_count: usize = 0,
    answers_a: []const []const u8 = &.{},
    answers_aaaa: []const []const u8 = &.{},
    query_error: ?anyerror = null,
    error_qtype: u16 = 1,
    // pending 请求
    pending_token: ?async_driver_mod.QueryToken = null,
    pending_query: []const u8 = &.{},

    fn submit(ptr: *anyopaque, req: async_driver_mod.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.pending_token = req.token;
        self.pending_query = req.dns_query;
    }

    fn cancel(ptr: *anyopaque, token: async_driver_mod.QueryToken) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (self.pending_token == token) {
            self.pending_token = null;
            self.pending_query = &.{};
        }
    }

    fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
        _ = ptr;
        return null;
    }

    fn pollFd(ptr: *anyopaque) ?async_driver_mod.DriverFd {
        _ = ptr;
        return null;
    }

    fn onEvent(
        ptr: *anyopaque,
        now_ns: u64,
        _: async_driver_mod.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        _ = now_ns;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const tok = self.pending_token orelse return;
        const query_data = self.pending_query;
        self.pending_token = null;
        self.pending_query = &.{};

        const parsed = dns.parseQuery(query_data, allocator) catch |err| {
            try out.append(allocator, .{ .token = tok, .err = err });
            return;
        };
        defer allocator.free(parsed.name);

        // 验证域名
        if (!std.mem.eql(u8, self.expect_name, parsed.name)) {
            try out.append(allocator, .{ .token = tok, .err = error.UnexpectedDomainName });
            return;
        }
        if (parsed.qtype != 1 and parsed.qtype != 28) {
            try out.append(allocator, .{ .token = tok, .err = error.UnexpectedQueryType });
            return;
        }
        if (self.query_count >= self.queries.len) {
            try out.append(allocator, .{ .token = tok, .err = error.TooManyQueries });
            return;
        }

        self.queries[self.query_count] = parsed.qtype;
        self.query_count += 1;

        if (self.query_error) |err| {
            if (parsed.qtype == self.error_qtype) {
                try out.append(allocator, .{ .token = tok, .err = err });
                return;
            }
        }

        const question = query_data[12..];
        const answers = switch (parsed.qtype) {
            1 => self.answers_a,
            28 => self.answers_aaaa,
            else => unreachable,
        };
        const body = buildBootstrapResponse(self.allocator, question, answers) catch |err| {
            try out.append(allocator, .{ .token = tok, .err = err });
            return;
        };
        errdefer self.allocator.free(body);
        try out.append(allocator, .{
            .token = tok,
            .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(self.allocator, body),
        });
        return;
    }

    fn onTimeout(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        return onEvent(ptr, now_ns, .{}, allocator, out);
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    fn metrics(ptr: *anyopaque) async_driver_mod.DriverMetricsSnapshot {
        _ = ptr;
        return .{};
    }

    const vtable = async_driver_mod.AsyncDriver.VTable{
        .submit = submit,
        .cancel = cancel,
        .next_deadline_ns = nextDeadlineNs,
        .poll_fd = pollFd,
        .on_event = onEvent,
        .on_timeout = onTimeout,
        .metrics = metrics,
        .deinit = deinit,
    };

    fn asDriver(self: *@This()) async_driver_mod.AsyncDriver {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

test "upstream.resolver: bootstrap resolver queries A first" {
    const allocator = std.testing.allocator;

    var handler = FakeBootstrapAsyncDriver{
        .allocator = allocator,
        .expect_name = "proxy.example.com",
        .answers_a = &[_][]const u8{"1.2.3.4"},
    };
    var drivers = [_]async_driver_mod.AsyncDriver{handler.asDriver()};

    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "bootstrap",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
        .protocol_type = .udp,
    };
    defer resolver.deinit();

    try resolver.ensureRuntime();
    const proxy_resolver = resolver.proxyAddressResolver();
    const addr = try proxy_resolver.resolve("proxy.example.com", 1080, allocator);

    try std.testing.expectEqual(@as(usize, 1), handler.query_count);
    try std.testing.expectEqual(@as(u16, 1), handler.queries[0]);
    try std.testing.expectEqual(@as(u16, 1080), addr.getPort());

    const ip = try addr.getIpBytes();
    switch (ip) {
        .ip4 => |bytes| try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4 }, &bytes),
        .ip6 => return error.UnexpectedAddressFamily,
    }
}

test "upstream.resolver: bootstrap resolver falls back to AAAA" {
    const allocator = std.testing.allocator;

    var handler = FakeBootstrapAsyncDriver{
        .allocator = allocator,
        .expect_name = "proxy6.example.com",
        .answers_a = &.{},
        .answers_aaaa = &[_][]const u8{"2001:db8::10"},
    };
    var drivers = [_]async_driver_mod.AsyncDriver{handler.asDriver()};

    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "bootstrap",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
        .protocol_type = .udp,
    };
    defer resolver.deinit();

    try resolver.ensureRuntime();
    const proxy_resolver = resolver.proxyAddressResolver();
    const addr = try proxy_resolver.resolve("proxy6.example.com", 2080, allocator);

    try std.testing.expectEqual(@as(usize, 2), handler.query_count);
    try std.testing.expectEqual(@as(u16, 1), handler.queries[0]);
    try std.testing.expectEqual(@as(u16, 28), handler.queries[1]);
    try std.testing.expectEqual(@as(u16, 2080), addr.getPort());
    try std.testing.expectEqual(@as(u32, wizdns.platform.compat.socket.AF.INET6), addr.family());
}

const FakeBlockingPollAsyncDriver = struct {
    wakeup: compat_wakeup.WakeupSocket,
    submitted: std.Io.Event = .unset,
    pending_token: ?async_driver_mod.QueryToken = null,

    fn submit(ptr: *anyopaque, req: async_driver_mod.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.pending_token = req.token;
        self.submitted.set(std.testing.io);
    }

    fn cancel(ptr: *anyopaque, token: async_driver_mod.QueryToken) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (self.pending_token == token) {
            self.pending_token = null;
        }
    }

    fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
        _ = ptr;
        return null;
    }

    fn pollFd(ptr: *anyopaque) ?async_driver_mod.DriverFd {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return .{ .fd = self.wakeup.recv_sock, .interest = .{ .read = true } };
    }

    fn onEvent(
        ptr: *anyopaque,
        now_ns: u64,
        _: async_driver_mod.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        _ = ptr;
        _ = now_ns;
        _ = allocator;
        _ = out;
        return;
    }

    fn onTimeout(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        return onEvent(ptr, now_ns, .{}, allocator, out);
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    fn metrics(ptr: *anyopaque) async_driver_mod.DriverMetricsSnapshot {
        _ = ptr;
        return .{};
    }

    const vtable = async_driver_mod.AsyncDriver.VTable{
        .submit = submit,
        .cancel = cancel,
        .next_deadline_ns = nextDeadlineNs,
        .poll_fd = pollFd,
        .on_event = onEvent,
        .on_timeout = onTimeout,
        .metrics = metrics,
        .deinit = deinit,
    };

    fn asDriver(self: *@This()) async_driver_mod.AsyncDriver {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

fn FakeMultiplexAsyncDriverFor(comptime driver: type) type {
    return struct {
        mutex: std.Io.Mutex = .init,
        delay_ns: u64 = 0,
        peak_pending: usize = 0,
        submit_count: usize = 0,
        cancel_count: usize = 0,
        deinit_count: usize = 0,
        deinit_thread: ?std.Thread.Id = null,
        metrics_calls: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        peer_stream_capacity: usize = 1024,
        connection_ready: bool = true,
        connection_active: bool = false,
        peer_capacity_known: bool = true,
        response_query_override: ?[]const u8 = null,
        allocator: ?std.mem.Allocator = null,
        pending: [8]?Pending = @splat(null),

        const Pending = struct {
            token: driver.QueryToken,
            query: []const u8,
            ready_at_ns: u64,
            deadline_ns: u64,
        };

        fn submit(ptr: *anyopaque, req: driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);

            self.submit_count += 1;

            var active: usize = 0;
            var free_idx: ?usize = null;
            for (self.pending, 0..) |entry, idx| {
                if (entry == null and free_idx == null) free_idx = idx;
                if (entry != null) active += 1;
            }
            const slot_idx = free_idx orelse return error.OutOfMemory;
            const query = try allocator.dupe(u8, req.dns_query);
            self.allocator = allocator;
            self.connection_active = true;
            self.pending[slot_idx] = .{
                .token = req.token,
                .query = query,
                .ready_at_ns = compat_time.monotonicNs() + self.delay_ns,
                .deadline_ns = req.deadline_ns,
            };
            self.peak_pending = @max(self.peak_pending, active + 1);
        }

        fn cancel(ptr: *anyopaque, token: driver.QueryToken) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);

            for (&self.pending) |*entry| {
                if (entry.*) |pending| {
                    if (pending.token == token) {
                        self.cancel_count += 1;
                        if (self.allocator) |allocator| allocator.free(pending.query);
                        entry.* = null;
                        return;
                    }
                }
            }
        }

        fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);

            var min_deadline: ?u64 = null;
            for (self.pending) |entry| {
                if (entry) |pending| {
                    const due = @min(pending.ready_at_ns, pending.deadline_ns);
                    min_deadline = if (min_deadline) |cur|
                        @min(cur, due)
                    else
                        due;
                }
            }
            return min_deadline;
        }

        fn pollFd(ptr: *anyopaque) ?driver.DriverFd {
            _ = ptr;
            return null;
        }

        fn onEvent(
            ptr: *anyopaque,
            now_ns: u64,
            _: driver.DriverReady,
            allocator: std.mem.Allocator,
            out: *std.ArrayList(driver.QueryResponse),
        ) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);

            for (&self.pending) |*entry| {
                if (entry.*) |pending| {
                    const expired = now_ns >= pending.deadline_ns and pending.deadline_ns <= pending.ready_at_ns;
                    if (!expired and now_ns < pending.ready_at_ns) continue;

                    entry.* = null;
                    defer if (self.allocator) |pending_allocator| pending_allocator.free(pending.query);
                    if (expired) {
                        try out.append(allocator, .{
                            .token = pending.token,
                            .err = error.Timeout,
                        });
                        continue;
                    }
                    const response_query = self.response_query_override orelse pending.query;
                    const body = try dns.buildRejectResponse(response_query, 0, allocator);
                    errdefer allocator.free(body);
                    try out.append(allocator, .{
                        .token = pending.token,
                        .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(allocator, body),
                    });
                }
            }
            return;
        }

        fn onTimeout(
            ptr: *anyopaque,
            now_ns: u64,
            allocator: std.mem.Allocator,
            out: *std.ArrayList(driver.QueryResponse),
        ) anyerror!void {
            return onEvent(ptr, now_ns, .{}, allocator, out);
        }

        fn deinit(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.deinit_count += 1;
            self.deinit_thread = std.Thread.getCurrentId();
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);

            const allocator = self.allocator orelse return;
            for (&self.pending) |*entry| {
                if (entry.*) |pending| {
                    allocator.free(pending.query);
                    entry.* = null;
                }
            }
        }

        fn metrics(ptr: *anyopaque) driver.DriverMetricsSnapshot {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            _ = self.metrics_calls.fetchAdd(1, .seq_cst);
            return .{
                .multiplexed_connection_active = self.connection_active,
                .multiplexed_connection_ready = self.connection_ready,
                .multiplexed_peer_capacity_known = self.peer_capacity_known,
                .multiplexed_peer_stream_capacity = self.peer_stream_capacity,
            };
        }

        const vtable = driver.AsyncDriver.VTable{
            .submit = submit,
            .cancel = cancel,
            .next_deadline_ns = nextDeadlineNs,
            .poll_fd = pollFd,
            .on_event = onEvent,
            .on_timeout = onTimeout,
            .metrics = metrics,
            .deinit = deinit,
        };

        fn asDriver(self: *@This()) driver.AsyncDriver {
            return .{ .ptr = self, .vtable = &vtable };
        }
    };
}

const FakeMultiplexAsyncDriver = FakeMultiplexAsyncDriverFor(async_driver_mod);
const InternalFakeMultiplexAsyncDriver = FakeMultiplexAsyncDriverFor(internal_async_driver_mod);

fn FakeLaneOwningAsyncDriverFor(comptime driver: type) type {
    return struct {
        allocator: std.mem.Allocator,
        submit_count: usize = 0,
        cancel_count: usize = 0,
        cancel_calls: usize = 0,
        pending_token: ?driver.QueryToken = null,
        owned_query: ?[]u8 = null,
        block_submit: bool = false,
        submit_entered: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        allow_submit: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

        fn submit(ptr: *anyopaque, req: driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
            _ = ptr;
            _ = req;
            _ = allocator;
            return error.UnexpectedFallbackSubmit;
        }

        fn submitOwned(ptr: *anyopaque, req: driver.OwnedQueryRequest, allocator: std.mem.Allocator) anyerror!void {
            _ = allocator;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (self.owned_query != null) return error.OutOfMemory;
            if (self.block_submit) {
                self.submit_entered.store(true, .release);
                while (!self.allow_submit.load(.acquire)) std.atomic.spinLoopHint();
            }
            self.submit_count += 1;
            self.pending_token = req.token;
            self.owned_query = req.dns_query;
        }

        fn cancel(ptr: *anyopaque, token: driver.QueryToken) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.cancel_calls += 1;
            if (self.pending_token != token) return;
            self.cancel_count += 1;
            self.pending_token = null;
            if (self.owned_query) |query| {
                self.allocator.free(query);
                self.owned_query = null;
            }
        }

        fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
            _ = ptr;
            return null;
        }

        fn pollFd(ptr: *anyopaque) ?driver.DriverFd {
            _ = ptr;
            return null;
        }

        fn onEvent(
            ptr: *anyopaque,
            now_ns: u64,
            _: driver.DriverReady,
            allocator: std.mem.Allocator,
            out: *std.ArrayList(driver.QueryResponse),
        ) anyerror!void {
            _ = ptr;
            _ = now_ns;
            _ = allocator;
            _ = out;
            return;
        }

        fn onTimeout(
            ptr: *anyopaque,
            now_ns: u64,
            allocator: std.mem.Allocator,
            out: *std.ArrayList(driver.QueryResponse),
        ) anyerror!void {
            return onEvent(ptr, now_ns, .{}, allocator, out);
        }

        fn metrics(ptr: *anyopaque) driver.DriverMetricsSnapshot {
            _ = ptr;
            return .{
                .multiplexed_connection_active = true,
                .multiplexed_connection_ready = true,
                .multiplexed_peer_capacity_known = true,
                .multiplexed_peer_stream_capacity = 128,
            };
        }

        fn deinit(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.cleanup();
        }

        fn cleanup(self: *@This()) void {
            if (self.owned_query) |query| {
                self.allocator.free(query);
                self.owned_query = null;
            }
        }

        const vtable = driver.AsyncDriver.VTable{
            .submit = submit,
            .submit_owned = submitOwned,
            .cancel = cancel,
            .next_deadline_ns = nextDeadlineNs,
            .poll_fd = pollFd,
            .on_event = onEvent,
            .on_timeout = onTimeout,
            .metrics = metrics,
            .deinit = deinit,
        };

        fn asDriver(self: *@This()) driver.AsyncDriver {
            return .{ .ptr = self, .vtable = &vtable };
        }
    };
}

const FakeLaneOwningAsyncDriver = FakeLaneOwningAsyncDriverFor(async_driver_mod);
const InternalFakeLaneOwningAsyncDriver = FakeLaneOwningAsyncDriverFor(internal_async_driver_mod);

const DirectCompletionSink = struct {
    allocator: std.mem.Allocator,
    seen: usize = 0,
    dropped: usize = 0,
    token: internal_async_driver_mod.QueryToken = 0,
    body_len: usize = 0,

    fn complete(ctx: *anyopaque, resp: internal_async_driver_mod.QueryResponse) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.seen += 1;
        self.token = resp.token;
        self.body_len = resp.body.slice().len;
        var owned = resp;
        owned.body.deinit();
    }

    fn drop(ctx: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.dropped += 1;
    }
};

const ReentrantDropSink = struct {
    lane: *resolver_internals.runtime_lane.RuntimeLane,
    token: internal_async_driver_mod.QueryToken,
    dropped: usize = 0,

    fn complete(_: *anyopaque, _: internal_async_driver_mod.QueryResponse) void {}

    fn drop(ctx: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.dropped += 1;
        self.lane.cancel(self.token);
    }
};

fn submitRuntimeLane(
    lane: *resolver_internals.runtime_lane.RuntimeLane,
    token: internal_async_driver_mod.QueryToken,
    request_id: [8]u8,
    packet: []const u8,
    deadline_ns: u64,
    sink: *DirectCompletionSink,
) !void {
    _ = try lane.submit(.{
        .token = token,
        .request_id = request_id,
        .dns_query = packet,
        .deadline_ns = deadline_ns,
    }, .{
        .ctx = sink,
        .complete = DirectCompletionSink.complete,
        .drop = DirectCompletionSink.drop,
    }, null);
}

fn ReadyEventBeforeTimeoutDriverFor(comptime driver: type) type {
    return struct {
        token: ?driver.QueryToken = null,
        query: []const u8 = &.{},
        deadline_ns: u64 = 0,
        poll_wakeup: ?*compat_wakeup.WakeupSocket = null,
        read_watch_fd: ?socket.socket_t = null,
        interest: driver.DriverInterest = .{ .read = true },
        on_event_count: usize = 0,
        on_timeout_count: usize = 0,

        fn submit(ptr: *anyopaque, req: driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
            _ = allocator;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.token = req.token;
            self.query = req.dns_query;
            self.deadline_ns = req.deadline_ns;
        }

        fn cancel(ptr: *anyopaque, token: driver.QueryToken) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (self.token == token) self.token = null;
        }

        fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return if (self.token != null) self.deadline_ns else null;
        }

        fn pollFd(ptr: *anyopaque) ?driver.DriverFd {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (self.poll_wakeup) |wakeup| {
                return .{ .fd = wakeup.recv_sock, .interest = self.interest, .read_watch_fd = self.read_watch_fd };
            }
            return null;
        }

        fn onEvent(
            ptr: *anyopaque,
            now_ns: u64,
            _: driver.DriverReady,
            allocator: std.mem.Allocator,
            out: *std.ArrayList(driver.QueryResponse),
        ) anyerror!void {
            _ = now_ns;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.on_event_count += 1;
            const token = self.token orelse return;
            const body = try dns.buildRejectResponse(self.query, 0, allocator);
            errdefer allocator.free(body);
            try out.append(allocator, .{
                .token = token,
                .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(allocator, body),
            });
            self.token = null;
            return;
        }

        fn onTimeout(
            ptr: *anyopaque,
            now_ns: u64,
            allocator: std.mem.Allocator,
            out: *std.ArrayList(driver.QueryResponse),
        ) anyerror!void {
            _ = now_ns;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.on_timeout_count += 1;
            const token = self.token orelse return;
            try out.append(allocator, .{ .token = token, .err = error.Timeout });
            self.token = null;
            return;
        }

        fn metrics(ptr: *anyopaque) driver.DriverMetricsSnapshot {
            _ = ptr;
            return .{
                .multiplexed_connection_active = true,
                .multiplexed_connection_ready = true,
                .multiplexed_peer_capacity_known = true,
                .multiplexed_peer_stream_capacity = 8,
            };
        }

        fn deinit(ptr: *anyopaque) void {
            _ = ptr;
        }

        const vtable = driver.AsyncDriver.VTable{
            .submit = submit,
            .cancel = cancel,
            .next_deadline_ns = nextDeadlineNs,
            .poll_fd = pollFd,
            .on_event = onEvent,
            .on_timeout = onTimeout,
            .metrics = metrics,
            .deinit = deinit,
        };

        fn asDriver(self: *@This()) driver.AsyncDriver {
            return .{ .ptr = self, .vtable = &vtable };
        }
    };
}

const ReadyEventBeforeTimeoutDriver = ReadyEventBeforeTimeoutDriverFor(async_driver_mod);
const InternalReadyEventBeforeTimeoutDriver = ReadyEventBeforeTimeoutDriverFor(internal_async_driver_mod);

const ResolverDirectAsyncCtx = struct {
    done: std.Io.Event = .unset,
    published: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    completion_saw_publish: bool = false,
    cancel_on_publish: bool = false,
    generation: u64 = 0,
    err: ?anyerror = null,
    body: upstreams.async_operation.ResponseBody = .empty,

    fn complete(ctx: *anyopaque, generation: u64, completion_in: upstreams.async_operation.UpstreamCompletion) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.completion_saw_publish = self.published.load(.acquire);
        self.generation = generation;
        var completion = completion_in;
        switch (completion) {
            .ok => |*ok| self.body = upstreams.async_operation.ResponseBody.moveFrom(&ok.body),
            .failed, .rejected => |err| self.err = err,
            .canceled => self.err = error.Canceled,
        }
        completion.deinit();
        self.done.set(std.testing.io);
    }

    fn publish(ctx: *anyopaque, operation: upstreams.async_operation.AsyncOperation) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        _ = operation;
        self.published.store(true, .release);
        return self.cancel_on_publish;
    }
};

const QueryOperationAsyncCtx = struct {
    done: std.Io.Event = .unset,
    generation: u64 = 0,
    completion: upstreams.async_operation.UpstreamCompletion = .canceled,

    fn complete(ctx: *anyopaque, generation: u64, completion_in: upstreams.async_operation.UpstreamCompletion) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.generation = generation;
        self.completion = completion_in;
        self.done.set(std.testing.io);
    }

    fn takeCompletion(self: *@This()) upstreams.async_operation.UpstreamCompletion {
        const completion = self.completion;
        self.completion = .canceled;
        return completion;
    }
};

fn waitResolverDirectAsync(ctx: *ResolverDirectAsyncCtx, op: *upstreams.async_operation.AsyncOperation) !void {
    ctx.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } }) catch |err| {
        op.cancel();
        return err;
    };
}

fn waitQueryOperationAsync(ctx: *QueryOperationAsyncCtx, op: *query_operation.Operation) !void {
    ctx.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } }) catch |err| {
        op.cancel();
        return err;
    };
}

fn startQueryOperationPending(
    op: *query_operation.Operation,
    target: upstreams.Upstream,
    packet: []const u8,
    request_id: [8]u8,
    ctx: *QueryOperationAsyncCtx,
    allocator: std.mem.Allocator,
) !query_operation.PendingUpstream {
    var step = try op.startForwardOnly(.{
        .target = target,
        .query_packet = packet,
        .request_id = request_id,
        .allocator = allocator,
        .completion_ctx = ctx,
        .completion_fn = QueryOperationAsyncCtx.complete,
    });
    return switch (step) {
        .pending_upstream => |pending| pending,
        else => {
            step.deinit();
            return error.UnexpectedResult;
        },
    };
}

const FakeClaimedMultiplexAsyncDriver = struct {
    entered_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    on_event_calls: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    allow_complete: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    pending_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    peer_stream_capacity: usize = 2,
    poll_wakeup: ?compat_wakeup.WakeupSocket = null,
    pending: [2]?Pending = @splat(null),

    const Pending = struct {
        token: async_driver_mod.QueryToken,
        query: []const u8,
    };

    fn submit(ptr: *anyopaque, req: async_driver_mod.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        for (&self.pending) |*entry| {
            if (entry.* == null) {
                entry.* = .{
                    .token = req.token,
                    .query = req.dns_query,
                };
                _ = self.pending_count.fetchAdd(1, .seq_cst);
                return;
            }
        }
        return error.OutOfMemory;
    }

    fn cancel(ptr: *anyopaque, token: async_driver_mod.QueryToken) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        for (&self.pending) |*entry| {
            if (entry.*) |pending| {
                if (pending.token == token) {
                    entry.* = null;
                    _ = self.pending_count.fetchSub(1, .seq_cst);
                    return;
                }
            }
        }
    }

    fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
        _ = ptr;
        return null;
    }

    fn pollFd(ptr: *anyopaque) ?async_driver_mod.DriverFd {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (self.poll_wakeup) |wakeup| {
            return .{ .fd = wakeup.recv_sock, .interest = .{ .read = true } };
        }
        return null;
    }

    fn onEvent(
        ptr: *anyopaque,
        now_ns: u64,
        _: async_driver_mod.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        _ = now_ns;
        const self: *@This() = @ptrCast(@alignCast(ptr));

        _ = self.on_event_calls.fetchAdd(1, .seq_cst);
        _ = self.entered_count.fetchAdd(1, .seq_cst);
        while (!self.allow_complete.load(.acquire)) {
            // 中文说明：这个 fake 用来验证 owner thread 独占驱动；取消后若没有
            // pending 请求，onEvent 必须返回，否则 resolver.deinit() 会一直 join。
            if (self.pending_count.load(.acquire) == 0) return;
            compat_time.sleepNs(100 * std.time.ns_per_us);
        }

        for (&self.pending) |*entry| {
            if (entry.*) |pending| {
                const body = try dns.buildRejectResponse(pending.query, 0, allocator);
                errdefer allocator.free(body);
                try out.append(allocator, .{
                    .token = pending.token,
                    .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(allocator, body),
                });
                entry.* = null;
                _ = self.pending_count.fetchSub(1, .seq_cst);
            }
        }

        return;
    }

    fn onTimeout(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        return onEvent(ptr, now_ns, .{}, allocator, out);
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    fn metrics(ptr: *anyopaque) async_driver_mod.DriverMetricsSnapshot {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return .{
            .multiplexed_connection_active = true,
            .multiplexed_connection_ready = true,
            .multiplexed_peer_capacity_known = true,
            .multiplexed_peer_stream_capacity = self.peer_stream_capacity,
        };
    }

    const vtable = async_driver_mod.AsyncDriver.VTable{
        .submit = submit,
        .cancel = cancel,
        .next_deadline_ns = nextDeadlineNs,
        .poll_fd = pollFd,
        .on_event = onEvent,
        .on_timeout = onTimeout,
        .metrics = metrics,
        .deinit = deinit,
    };

    fn asDriver(self: *@This()) async_driver_mod.AsyncDriver {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

const FakeErrorAsyncDriver = struct {
    err: anyerror,
    pending_token: ?async_driver_mod.QueryToken = null,

    fn submit(ptr: *anyopaque, req: async_driver_mod.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.pending_token = req.token;
    }

    fn cancel(ptr: *anyopaque, token: async_driver_mod.QueryToken) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (self.pending_token == token) self.pending_token = null;
    }

    fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
        _ = ptr;
        return compat_time.monotonicNs();
    }

    fn pollFd(ptr: *anyopaque) ?async_driver_mod.DriverFd {
        _ = ptr;
        return null;
    }

    fn onEvent(
        ptr: *anyopaque,
        now_ns: u64,
        _: async_driver_mod.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        _ = now_ns;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const token = self.pending_token orelse return;
        self.pending_token = null;
        try out.append(allocator, .{
            .token = token,
            .body = .empty,
            .err = self.err,
        });
        return;
    }

    fn onTimeout(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        return onEvent(ptr, now_ns, .{}, allocator, out);
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    fn metrics(ptr: *anyopaque) async_driver_mod.DriverMetricsSnapshot {
        _ = ptr;
        return .{};
    }

    const vtable = async_driver_mod.AsyncDriver.VTable{
        .submit = submit,
        .cancel = cancel,
        .next_deadline_ns = nextDeadlineNs,
        .poll_fd = pollFd,
        .on_event = onEvent,
        .on_timeout = onTimeout,
        .metrics = metrics,
        .deinit = deinit,
    };

    fn asDriver(self: *@This()) async_driver_mod.AsyncDriver {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

const FakeCircuitAsyncDriver = struct {
    fail: bool = true,
    err: anyerror = error.FakeCircuitFailure,
    submit_count: usize = 0,
    pending_token: ?async_driver_mod.QueryToken = null,
    pending_query: []const u8 = &.{},

    fn submit(ptr: *anyopaque, req: async_driver_mod.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.submit_count += 1;
        self.pending_token = req.token;
        self.pending_query = req.dns_query;
    }

    fn cancel(ptr: *anyopaque, token: async_driver_mod.QueryToken) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (self.pending_token == token) {
            self.pending_token = null;
            self.pending_query = &.{};
        }
    }

    fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
        _ = ptr;
        return compat_time.monotonicNs();
    }

    fn pollFd(ptr: *anyopaque) ?async_driver_mod.DriverFd {
        _ = ptr;
        return null;
    }

    fn onEvent(
        ptr: *anyopaque,
        now_ns: u64,
        _: async_driver_mod.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        _ = now_ns;
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const token = self.pending_token orelse return;
        const query = self.pending_query;
        self.pending_token = null;
        self.pending_query = &.{};

        if (self.fail) {
            try out.append(allocator, .{ .token = token, .err = self.err });
            return;
        }

        const body = try dns.buildRejectResponse(query, 0, allocator);
        errdefer allocator.free(body);
        try out.append(allocator, .{
            .token = token,
            .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(allocator, body),
        });
        return;
    }

    fn onTimeout(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        return onEvent(ptr, now_ns, .{}, allocator, out);
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    fn metrics(ptr: *anyopaque) async_driver_mod.DriverMetricsSnapshot {
        _ = ptr;
        return .{};
    }

    const vtable = async_driver_mod.AsyncDriver.VTable{
        .submit = submit,
        .cancel = cancel,
        .next_deadline_ns = nextDeadlineNs,
        .poll_fd = pollFd,
        .on_event = onEvent,
        .on_timeout = onTimeout,
        .metrics = metrics,
        .deinit = deinit,
    };

    fn asDriver(self: *@This()) async_driver_mod.AsyncDriver {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

const PublicationDriver = enum { ready, claimed, circuit };

fn fakeResponsePublication(allocator: std.mem.Allocator, kind: PublicationDriver) !void {
    var ready = ReadyEventBeforeTimeoutDriver{};
    var claimed = FakeClaimedMultiplexAsyncDriver{ .allow_complete = .init(true) };
    var circuit = FakeCircuitAsyncDriver{ .fail = false };
    const driver = switch (kind) {
        .ready => ready.asDriver(),
        .claimed => claimed.asDriver(),
        .circuit => circuit.asDriver(),
    };
    defer driver.deinit();
    const packet = try buildDnsQuery(std.testing.allocator, 0x1234, "publication.test", 1);
    defer std.testing.allocator.free(packet);
    try driver.submit(.{ .token = 1, .request_id = @splat('P'), .dns_query = packet, .deadline_ns = 1 }, std.testing.allocator);
    var out: std.ArrayList(async_driver_mod.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    try driver.onEvent(0, .{}, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(u64, 1), out.items[0].token);
    try std.testing.expect(out.items[0].err == null);
    try dns.response_validation.validateResponseMatchesQuery(out.items[0].body.slice(), packet);
}

test "upstream fixture: ready claimed and circuit drivers release failed response publication" {
    for (std.meta.tags(PublicationDriver)) |kind| {
        try std.testing.checkAllAllocationFailures(std.testing.allocator, fakeResponsePublication, .{kind});
    }
}

test "upstream.resolver: stop interrupts blocking async driver poll" {
    const allocator = std.testing.allocator;

    try compat_signal.init();
    defer compat_signal.deinit();

    var fake_driver = FakeBlockingPollAsyncDriver{
        .wakeup = try compat_wakeup.WakeupSocket.init(),
    };
    defer fake_driver.wakeup.deinit();

    var stop_source: ti.runtime.stop_source.Source = .{};
    defer stop_source.deinit();
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "stop-aware",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .process_stop = &stop_source,
        .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
        .protocol_type = .udp,
        .timeout_ms = 5000,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x3800, "stop-aware.example", 1);
    defer allocator.free(packet);

    const ThreadCtx = struct {
        resolver: *upstreams.ProtocolResolver,
        packet: []const u8,
        canceled: bool = false,
        failed: ?anyerror = null,
        success: bool = false,
    };

    var ctx = ThreadCtx{ .resolver = &resolver, .packet = packet };
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(thread_ctx: *ThreadCtx) void {
            const response = upstream_blocking.queryBlocking(thread_ctx.resolver, "stop-aware.example", 1, thread_ctx.packet, "stopwait", null) catch |err| {
                if (err == error.Interrupted or err == error.Canceled) {
                    thread_ctx.canceled = true;
                } else {
                    thread_ctx.failed = err;
                }
                return;
            };
            var owned_response = response;
            owned_response.deinit();
            thread_ctx.success = true;
        }
    }.run, .{&ctx});

    var joined = false;
    defer if (!joined) {
        stop_source.stop();
        worker.join();
    };
    try fake_driver.submitted.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    stop_source.stop();
    worker.join();
    joined = true;

    try std.testing.expect(ctx.canceled);
    try std.testing.expect(ctx.failed == null);
    try std.testing.expect(!ctx.success);
}

test "upstream.resolver: transport budget rejects second query immediately when full" {
    const allocator = std.testing.allocator;

    var wakeup_a = try compat_wakeup.WakeupSocket.init();
    defer wakeup_a.deinit();
    var wakeup_b = try compat_wakeup.WakeupSocket.init();
    defer wakeup_b.deinit();

    var driver_a = FakeBlockingPollAsyncDriver{ .wakeup = wakeup_a };
    var driver_b = FakeBlockingPollAsyncDriver{ .wakeup = wakeup_b };
    var drivers = [_]async_driver_mod.AsyncDriver{
        driver_a.asDriver(),
        driver_b.asDriver(),
    };

    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "budget-unit",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .protocol_type = .udp,
        .timeout_ms = 200,
        .query_limit = 1,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x3801, "budget.test", 1);
    defer allocator.free(packet);

    const Noop = struct {
        fn complete(_: *anyopaque, _: u64, value: upstreams.async_operation.UpstreamCompletion) void {
            var owned = value;
            owned.deinit();
        }
    };
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var first = try resolver.submitRuntimeAsync(.{
        .name = "budget.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "budget-a".*,
        .generation = 1,
        .completion_ctx = &resolver,
        .completion_fn = Noop.complete,
    });
    defer first.cancel();

    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    try std.testing.expectError(error.UpstreamBusy, resolver.submitRuntimeAsync(.{
        .name = "budget.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "budget-b".*,
        .generation = 2,
        .completion_ctx = &resolver,
        .completion_fn = Noop.complete,
    }));

    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(@as(usize, 1), snapshot.target_concurrency);
    try std.testing.expectEqual(@as(u64, 1), snapshot.budget_rejected_total);
    try std.testing.expectEqual(@as(u64, 0), snapshot.failures_total);
}

test "upstream.resolver: lane init failure rolls back inflight budget" {
    const allocator = std.testing.allocator;

    var failing_allocator = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    var fake_driver = FakeBootstrapAsyncDriver{
        .allocator = allocator,
        .expect_name = "unused.example",
    };
    var drivers: [9]async_driver_mod.AsyncDriver = undefined;
    for (&drivers) |*driver| {
        driver.* = fake_driver.asDriver();
    }
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "budget-rollback",
        .allocator = failing_allocator.allocator(),
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .protocol_type = .udp,
        .timeout_ms = 20,
        .query_limit = 1,
    };
    defer resolver.deinit();

    try std.testing.expectError(error.OutOfMemory, resolver.ensureRuntime());
    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(@as(usize, 0), snapshot.inflight);
    try std.testing.expectEqual(@as(u64, 0), snapshot.failures_total);
    try std.testing.expectEqual(@as(u64, 0), snapshot.requests_total);
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_lanes.len);
}

test "upstream.resolver: runtime upstream shares one driver across concurrent queries" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{
        .delay_ns = 40 * std.time.ns_per_ms,
    };
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-shared",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const q1 = try buildDnsQuery(allocator, 0x2201, "mux-one.test", 1);
    defer allocator.free(q1);
    const q2 = try buildDnsQuery(allocator, 0x2202, "mux-two.test", 1);
    defer allocator.free(q2);

    const QueryCtx = struct {
        resolver: *upstreams.ProtocolResolver,
        allocator: std.mem.Allocator,
        packet: []const u8,
        qname: []const u8,
        request_id: []const u8,
        response: ?upstreams.OwnedQueryResponse = null,
        err: ?anyerror = null,
    };

    var ctx1 = QueryCtx{ .resolver = &resolver, .allocator = allocator, .packet = q1, .qname = "mux-one.test", .request_id = "mux-1" };
    var ctx2 = QueryCtx{ .resolver = &resolver, .allocator = allocator, .packet = q2, .qname = "mux-two.test", .request_id = "mux-2" };

    const worker = struct {
        fn run(ctx: *QueryCtx) void {
            ctx.response = upstream_blocking.queryBlocking(ctx.resolver, ctx.qname, 1, ctx.packet, ctx.request_id, null) catch |err| {
                ctx.err = err;
                return;
            };
        }
    };

    defer if (ctx1.response) |*resp| resp.deinit();
    defer if (ctx2.response) |*resp| resp.deinit();
    {
        const t1 = try std.Thread.spawn(.{}, worker.run, .{&ctx1});
        defer t1.join();
        const t2 = try std.Thread.spawn(.{}, worker.run, .{&ctx2});
        defer t2.join();
    }

    try std.testing.expect(ctx1.err == null);
    try std.testing.expect(ctx2.err == null);
    try std.testing.expect(fake_driver.peak_pending >= 2);

    const hdr1 = try dns.parseHeader((ctx1.response orelse return error.TestUnexpectedResult).body.slice());
    const hdr2 = try dns.parseHeader((ctx2.response orelse return error.TestUnexpectedResult).body.slice());
    try std.testing.expectEqual(@as(u16, 0x2201), hdr1.id);
    try std.testing.expectEqual(@as(u16, 0x2202), hdr2.id);
}

test "upstream.resolver: unknown peer capacity does not impose a lane query slice" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeMultiplexAsyncDriver{ .connection_ready = false, .peer_capacity_known = false };
    var lanes: [1]resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lanes[0], allocator, fake_driver.asDriver(), 3);
    defer lane_fixture.deinit(&lanes[0]);
    // Resolver admission owns the business bound; this primitive only bounds physical records.
    for (0..lanes[0].operationCapacity()) |_| {
        try std.testing.expectEqual(@as(?usize, 0), resolver_internals.lanes.tryReserveRuntimeLaneIndex(&lanes, 1, 0));
    }
    try std.testing.expectEqual(lanes[0].operationCapacity(), lanes[0].inflight());
    try std.testing.expectEqual(@as(?usize, null), resolver_internals.lanes.tryReserveRuntimeLaneIndex(&lanes, 1, 0));
    for (0..lanes[0].operationCapacity()) |_| lanes[0].releaseReservation();
}

test "upstream.resolver: lane selection only reads owner published capacity" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeMultiplexAsyncDriver{ .connection_ready = false, .peer_capacity_known = false };
    var lanes: [1]resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lanes[0], allocator, fake_driver.asDriver(), 2);
    defer lane_fixture.deinit(&lanes[0]);

    try std.testing.expect(lanes[0].tryReserve(2));
    defer lanes[0].releaseReservation();
    const calls_before = fake_driver.metrics_calls.load(.acquire);
    try std.testing.expectEqual(@as(?usize, 0), resolver_internals.lanes.tryReserveRuntimeLaneIndex(&lanes, 1, 0));
    defer lanes[0].releaseReservation();
    try std.testing.expectEqual(calls_before, fake_driver.metrics_calls.load(.acquire));
    try std.testing.expect(!lanes[0].capacitySnapshot().peer_capacity_known);
}

test "upstream.resolver: runtime lane control queues share the query budget" {
    const allocator = std.testing.allocator;

    var fake_drivers: [4]InternalFakeMultiplexAsyncDriver = .{ .{}, .{}, .{}, .{} };
    var drivers: [4]async_driver_mod.AsyncDriver = undefined;
    for (&drivers, &fake_drivers) |*driver, *fake_driver| driver.* = fake_driver.asDriver();

    var storage = try resolver_internals.runtime_lane.Storage.init(allocator, 16);
    defer storage.deinit();
    const lanes = try resolver_internals.runtime_lane.alloc(allocator, drivers[0..], &storage);
    defer {
        for (lanes) |*lane| lane.deinit();
        allocator.free(lanes);
    }

    for (lanes) |*lane| {
        try std.testing.expectEqual(@as(usize, 32), lane.operationCapacity());
        try std.testing.expectEqual(@as(usize, 64), lane.controls.queueStats().max_len);
    }
}

test "upstream.resolver: ready lane selection follows rotating hint" {
    const allocator = std.testing.allocator;

    var fake_drivers: [4]InternalFakeMultiplexAsyncDriver = .{
        .{}, .{}, .{}, .{},
    };
    var lanes: [4]resolver_internals.runtime_lane.RuntimeLane = undefined;
    var initialized: usize = 0;
    defer for (lanes[0..initialized]) |*lane| lane_fixture.deinit(lane);
    for (&lanes, &fake_drivers) |*lane, *fake_driver| {
        try lane_fixture.init(lane, allocator, fake_driver.asDriver(), 16);
        initialized += 1;
        lane.cached_connection_active.store(true, .release);
        lane.cached_connection_ready.store(true, .release);
        lane.cached_peer_capacity_known.store(true, .release);
        lane.cached_peer_stream_capacity.store(4, .release);
    }

    // A later lane advertises more spare capacity, but ranking the whole pool
    // would defeat the rotating hint and make every hot selection O(lanes).
    lanes[3].cached_peer_stream_capacity.store(64, .release);
    try std.testing.expectEqual(
        @as(?usize, 1),
        resolver_internals.lanes.tryReserveRuntimeLaneIndex(lanes[0..], lanes.len, 1),
    );
    try std.testing.expectEqual(@as(usize, 1), lanes[1].inflight());
    lanes[1].releaseReservation();
}

test "upstream.resolver: runtime lane owner drives shared driver once for concurrent async queries" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeClaimedMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-claim",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const q1_packet = try buildDnsQuery(allocator, 0x2211, "mux-claim-one.test", 1);
    defer allocator.free(q1_packet);
    const q2_packet = try buildDnsQuery(allocator, 0x2212, "mux-claim-two.test", 1);
    defer allocator.free(q2_packet);

    const WaitResp = struct {
        done: std.Io.Event = .unset,
        ok: bool = false,
        err: ?anyerror = null,

        fn complete(ctx: *anyopaque, _: u64, value: upstreams.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = value;
            defer owned.deinit();
            switch (owned) {
                .ok => self.ok = true,
                .failed, .rejected => |err| self.err = err,
                .canceled => self.err = error.Canceled,
            }
            self.done.set(std.testing.io);
        }
    };
    var w1 = WaitResp{};
    var w2 = WaitResp{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op1 = try resolver.submitRuntimeAsync(.{
        .name = "mux-claim-one.test",
        .qtype = 1,
        .query_packet = q1_packet,
        .request_id = "claim-01".*,
        .generation = 1,
        .completion_ctx = &w1,
        .completion_fn = WaitResp.complete,
    });
    defer op1.cancel();
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op2 = try resolver.submitRuntimeAsync(.{
        .name = "mux-claim-two.test",
        .qtype = 1,
        .query_packet = q2_packet,
        .request_id = "claim-02".*,
        .generation = 2,
        .completion_ctx = &w2,
        .completion_fn = WaitResp.complete,
    });
    defer op2.cancel();

    while (fake_driver.entered_count.load(.acquire) == 0) {
        compat_time.sleepNs(100 * std.time.ns_per_us);
    }
    const owner_drives_before_steps = fake_driver.on_event_calls.load(.acquire);
    try std.testing.expect(owner_drives_before_steps >= 1);
    try std.testing.expect(!w1.done.isSet());
    try std.testing.expect(!w2.done.isSet());

    fake_driver.allow_complete.store(true, .release);

    try w1.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    try w2.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    if (w1.err) |err| return err;
    if (w2.err) |err| return err;
    try std.testing.expect(w1.ok and w2.ok);
    try std.testing.expect(fake_driver.on_event_calls.load(.acquire) >= owner_drives_before_steps);
}

test "upstream.resolver: runtime lane zero-drives submits before waiting on poll fd" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeClaimedMultiplexAsyncDriver{
        .poll_wakeup = try compat_wakeup.WakeupSocket.init(),
    };
    defer if (fake_driver.poll_wakeup) |*wakeup| wakeup.deinit();

    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-zero-drive",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh3,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2213, "mux-zero-drive.test", 1);
    defer allocator.free(packet);

    const WaitResp = struct {
        done: std.Io.Event = .unset,
        ok: bool = false,
        err: ?anyerror = null,

        fn complete(ctx: *anyopaque, _: u64, value: upstreams.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = value;
            defer owned.deinit();
            switch (owned) {
                .ok => self.ok = true,
                .failed, .rejected => |err| self.err = err,
                .canceled => self.err = error.Canceled,
            }
            self.done.set(std.testing.io);
        }
    };
    var wait = WaitResp{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try resolver.submitRuntimeAsync(.{
        .name = "mux-zero-drive.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "zerodrv1".*,
        .generation = 1,
        .completion_ctx = &wait,
        .completion_fn = WaitResp.complete,
    });
    defer op.cancel();

    const deadline_ns = compat_time.monotonicNs() + 200 * std.time.ns_per_ms;
    while (fake_driver.entered_count.load(.acquire) == 0 and compat_time.monotonicNs() < deadline_ns) {
        compat_time.sleepNs(100 * std.time.ns_per_us);
    }

    try std.testing.expectEqual(@as(usize, 1), fake_driver.on_event_calls.load(.acquire));
    try std.testing.expect(!wait.done.isSet());

    fake_driver.allow_complete.store(true, .release);
    if (fake_driver.poll_wakeup) |*wakeup| wakeup.trigger();

    try wait.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    if (wait.err) |err| return err;
    try std.testing.expect(wait.ok);
}

test "upstream.resolver: runtime lane submitted cancel releases copy and requests driver progress" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2214, "mux-cancel-submitted.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2214;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXCAN01".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &sink);
    try std.testing.expectEqual(@as(usize, 1), lane.entry_count);

    const submit_needs_drive = lane.drainControlQueues(allocator);
    try std.testing.expect(submit_needs_drive);
    try std.testing.expectEqual(@as(usize, 1), fake_driver.submit_count);
    try std.testing.expectEqual(@as(usize, 1), lane.entry_count);

    lane.cancel(token);
    try std.testing.expectEqual(@as(usize, 1), lane.entry_count);
    try std.testing.expect(lane.controls.canceledLocked(lane.storage.entries.get(token).?.receiver.ticket));
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    try std.testing.expectEqual(@as(usize, 1), lane.inflight());

    const cancel_needs_drive = lane.drainControlQueues(allocator);
    try std.testing.expect(cancel_needs_drive);
    try std.testing.expectEqual(@as(usize, 0), lane.entry_count);
    try std.testing.expect(fake_driver.pending[0] == null);
}

test "upstream.resolver: canceled queries retain admission until owner cleanup under pressure" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 2);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    var sink = DirectCompletionSink{ .allocator = allocator };

    for (0..8) |round| {
        const base = round * 4;
        for (0..2) |i| {
            try std.testing.expect(lane.tryReserve(64));
            try submitRuntimeLane(&lane, @intCast(base + i), "MUXCAP01".*, "query", std.math.maxInt(u64), &sink);
        }
        try std.testing.expect(lane.drainControlQueues(allocator));
        lane.cancel(@intCast(base));
        try std.testing.expect(!lane.tryReserve(2));

        // A large peer limit cannot admit more work than the control queues own.
        for (2..4) |i| {
            try std.testing.expect(lane.tryReserve(64));
            try submitRuntimeLane(&lane, @intCast(base + i), "MUXCAP01".*, "query", std.math.maxInt(u64), &sink);
            lane.cancel(@intCast(base + i));
        }
        lane.cancel(@intCast(base + 1));
        lane.cancel(@intCast(base + 1));
        try std.testing.expect(!lane.tryReserve(64));
        try std.testing.expectEqual(@as(usize, 4), lane.inflight());
        try std.testing.expect(!RuntimeControls.isDrained(&lane));
        try std.testing.expect(lane.drainControlQueues(allocator));
        try std.testing.expectEqual(@as(usize, 0), lane.inflight());
        try std.testing.expect(RuntimeControls.isDrained(&lane));
        try std.testing.expectEqual((round + 1) * 2, fake_driver.cancel_count);
        try std.testing.expectEqual((round + 1) * 2, fake_driver.submit_count);
        try std.testing.expectEqual((round + 1) * 4, sink.dropped);
    }
}

test "upstream.resolver: shutdown cancels queued driver work before releasing its reservation" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeLaneOwningAsyncDriver{ .allocator = allocator };
    defer fake_driver.cleanup();
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 1);
    var initialized = true;
    defer if (initialized) lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(1));
    try submitRuntimeLane(&lane, 1, "MUXCAP02".*, "query", std.math.maxInt(u64), &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));
    lane.cancel(1);
    lane.failActive(error.Stopping);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
    try std.testing.expectEqual(@as(usize, 0), lane.controls.state().live);
    lane_fixture.deinit(&lane);
    initialized = false;
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
    try std.testing.expectEqual(@as(usize, 1), fake_driver.cancel_count);
    try std.testing.expect(fake_driver.owned_query == null);
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
    try std.testing.expectEqual(@as(usize, 0), sink.seen);
}

test "upstream.resolver: runtime lane failure completes every active query" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 4);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    var sinks = [_]DirectCompletionSink{
        .{ .allocator = allocator },
        .{ .allocator = allocator },
    };
    for (&sinks, 1..) |*sink, token| {
        try std.testing.expect(lane.tryReserve(4));
        try submitRuntimeLane(&lane, @intCast(token), "MUXFAIL0".*, "query", compat_time.monotonicNs() + std.time.ns_per_s, sink);
    }

    try std.testing.expect(lane.drainControlQueues(allocator));

    lane.failActive(error.ConnectionFailed);

    try std.testing.expectEqual(@as(usize, 0), lane.entry_count);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
    try std.testing.expectEqual(@as(usize, 2), fake_driver.cancel_count);
    try std.testing.expectEqual(@as(usize, 1), sinks[0].seen);
    try std.testing.expectEqual(@as(usize, 1), sinks[1].seen);
}

test "upstream.resolver: runtime lane transfers owned query to capable driver" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeLaneOwningAsyncDriver{ .allocator = allocator };
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer {
        fake_driver.cleanup();
        lane_fixture.deinit(&lane);
    }
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2216, "mux-owned-query.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2216;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXOWN01".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &sink);
    try std.testing.expectEqual(@as(usize, 1), lane.entry_count);
    try std.testing.expectEqual(@as(usize, 0), fake_driver.submit_count);
    try std.testing.expect(fake_driver.owned_query == null);

    try std.testing.expect(lane.drainControlQueues(allocator));
    try std.testing.expectEqual(@as(usize, 1), fake_driver.submit_count);
    try std.testing.expect(fake_driver.owned_query != null);
    try std.testing.expectEqual(@as(usize, 1), lane.entry_count);

    lane.cancel(token);
    _ = lane.drainControlQueues(allocator);
    try std.testing.expectEqual(@as(usize, 1), fake_driver.cancel_count);
    try std.testing.expect(fake_driver.owned_query == null);
}

test "upstream.resolver: cancel cannot reclaim query during driver ownership handoff" {
    const allocator = std.testing.allocator;
    const Lane = resolver_internals.runtime_lane.RuntimeLane;

    var fake_driver = InternalFakeLaneOwningAsyncDriver{
        .allocator = allocator,
        .block_submit = true,
    };
    var lane: Lane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer {
        fake_driver.cleanup();
        lane_fixture.deinit(&lane);
    }
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const token: internal_async_driver_mod.QueryToken = 2219;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXOWN02".*, "query", compat_time.monotonicNs() + std.time.ns_per_s, &sink);

    const Worker = struct {
        fn run(runtime_lane: *Lane, driver_allocator: std.mem.Allocator) void {
            _ = runtime_lane.drainControlQueues(driver_allocator);
        }
    };

    const worker = try std.Thread.spawn(.{}, Worker.run, .{ &lane, allocator });
    while (!fake_driver.submit_entered.load(.acquire)) std.atomic.spinLoopHint();
    lane.cancel(token);
    fake_driver.allow_submit.store(true, .release);
    worker.join();

    _ = lane.drainControlQueues(allocator);

    try std.testing.expectEqual(@as(usize, 1), fake_driver.submit_count);
    try std.testing.expectEqual(@as(usize, 1), fake_driver.cancel_count);
    try std.testing.expectEqual(@as(usize, 1), fake_driver.cancel_calls);
    try std.testing.expect(fake_driver.owned_query == null);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
}

test "upstream.resolver: queued driver submit failure completes sink" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeLaneOwningAsyncDriver{
        .allocator = allocator,
        .owned_query = try allocator.dupe(u8, "occupied"),
    };
    defer fake_driver.cleanup();
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 4);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(4));
    try submitRuntimeLane(&lane, 2250, "MUXFAIL1".*, "query", compat_time.monotonicNs() + std.time.ns_per_s, &sink);

    _ = lane.drainControlQueues(allocator);

    try std.testing.expectEqual(@as(usize, 0), lane.entry_count);
    try std.testing.expectEqual(@as(usize, 1), sink.seen);
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: runtime lane direct sink bypasses completion map" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2217, "mux-direct-sink.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2217;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXDIR01".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));

    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try lane.driveOwned(compat_time.monotonicNs(), .{}, allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), sink.seen);
    try std.testing.expectEqual(token, sink.token);
    try std.testing.expect(sink.body_len != 0);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: runtime lane consumes ready fd event before expired driver deadline" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalReadyEventBeforeTimeoutDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2220, "mux-ready-before-timeout.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2220;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXRDY01".*, packet, compat_time.monotonicNs() -| 1, &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));

    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try lane.driveOwned(compat_time.monotonicNs(), .{ .readable = true, .writable = false }, allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), fake_driver.on_event_count);
    try std.testing.expectEqual(@as(usize, 0), fake_driver.on_timeout_count);
    try std.testing.expectEqual(@as(usize, 1), sink.seen);
    try std.testing.expectEqual(token, sink.token);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: runtime owner probes ready fd before expired driver deadline" {
    const allocator = std.testing.allocator;

    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();
    wakeup.trigger();
    try net.waitReadable(wakeup.recv_sock, 1000);

    var fake_driver = InternalReadyEventBeforeTimeoutDriver{ .poll_wakeup = &wakeup };
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2221, "mux-owner-ready-before-timeout.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2221;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXOWNR1".*, packet, compat_time.monotonicNs() -| 1, &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));

    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try resolver_internals.runtime_event_loop.driveExpiredLaneReadyAware(&lane, compat_time.monotonicNs(), allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), fake_driver.on_event_count);
    try std.testing.expectEqual(@as(usize, 0), fake_driver.on_timeout_count);
    try std.testing.expectEqual(@as(usize, 1), sink.seen);
    try std.testing.expectEqual(token, sink.token);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: empty driver interest preserves the expired deadline despite ready data" {
    const allocator = std.testing.allocator;

    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();
    wakeup.trigger();

    var fake_driver = InternalReadyEventBeforeTimeoutDriver{ .poll_wakeup = &wakeup, .interest = .{} };
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2221, "mux-owner-ready-before-timeout.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2221;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXOWNR1".*, packet, compat_time.monotonicNs() -| 1, &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));

    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try resolver_internals.runtime_event_loop.driveExpiredLaneReadyAware(&lane, compat_time.monotonicNs(), allocator, &out);

    try std.testing.expectEqual(@as(usize, 0), fake_driver.on_event_count);
    try std.testing.expectEqual(@as(usize, 1), fake_driver.on_timeout_count);
    try std.testing.expectEqual(@as(usize, 1), sink.seen);
    try std.testing.expectEqual(token, sink.token);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: invalid driver fd is delivered as a readable error" {
    const allocator = std.testing.allocator;

    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();

    var fake_driver = InternalReadyEventBeforeTimeoutDriver{ .poll_wakeup = &wakeup, .interest = .{} };
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2223, "mux-invalid-fd.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2223;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXNVAL1".*, packet, compat_time.monotonicNs() -| 1, &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));

    socket.close(wakeup.recv_sock);
    defer wakeup.recv_sock = compat_poll.INVALID_FD;
    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try resolver_internals.runtime_event_loop.driveExpiredLaneReadyAware(&lane, compat_time.monotonicNs(), allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), fake_driver.on_event_count);
    try std.testing.expectEqual(@as(usize, 0), fake_driver.on_timeout_count);
    try std.testing.expectEqual(@as(usize, 1), sink.seen);
}

test "upstream.resolver: runtime lane direct sink cancel retains context until owner drain" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2218, "mux-direct-cancel.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2218;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXDRP01".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &sink);

    lane.cancel(token);
    lane.cancel(token);

    try std.testing.expectEqual(@as(usize, 0), sink.seen);
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    try std.testing.expectEqual(@as(usize, 1), lane.inflight());
    lane.stopOwned(error.Stopping);
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: runtime lane deinit drops direct sink" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    var deinitialized = false;
    defer if (!deinitialized) lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x221a, "mux-direct-shutdown.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2219;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXSTP01".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &sink);

    lane_fixture.deinit(&lane);
    deinitialized = true;

    try std.testing.expectEqual(@as(usize, 0), sink.seen);
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
}

test "upstream.resolver: runtime lane deinit invokes drop outside control lock" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeLaneOwningAsyncDriver{ .allocator = allocator };
    defer fake_driver.cleanup();
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    var deinitialized = false;
    defer if (!deinitialized) lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const token: internal_async_driver_mod.QueryToken = 2222;
    var sink = ReentrantDropSink{ .lane = &lane, .token = token };
    try std.testing.expect(lane.tryReserve(8));
    _ = try lane.submit(.{
        .token = token,
        .request_id = "MUXSTP02".*,
        .dns_query = "query",
        .deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s,
    }, .{
        .ctx = &sink,
        .complete = ReentrantDropSink.complete,
        .drop = ReentrantDropSink.drop,
    }, null);

    try std.testing.expect(lane.drainControlQueues(allocator));

    lane_fixture.deinit(&lane);
    deinitialized = true;

    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
    try std.testing.expectEqual(@as(usize, 1), fake_driver.cancel_count);
}

test "upstream.resolver: runtime lane late response after direct sink cancel is freed" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x221b, "mux-direct-late.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2220;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXLAT01".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));

    lane.cancel(token);

    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try lane.driveOwned(compat_time.monotonicNs(), .{}, allocator, &out);

    try std.testing.expectEqual(@as(usize, 0), sink.seen);
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    try std.testing.expectEqual(@as(usize, 1), lane.inflight());
    _ = lane.drainControlQueues(allocator);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
}

test "upstream.resolver: submitRuntimeAsync delivers completion callback" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-direct-resolver",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    var deinitialized = false;
    defer if (!deinitialized) resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2219, "mux-direct-resolver.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try resolver.submitRuntimeAsync(.{
        .name = "mux-direct-resolver.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'M', 'U', 'X', 'R', 'E', 'S', '0', '1' },
        .generation = 19,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
        .operation_sink = .{ .ctx = &ctx, .publish = ResolverDirectAsyncCtx.publish },
    });

    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();

    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.completion_saw_publish);
    try std.testing.expectEqual(@as(u64, 19), ctx.generation);
    try std.testing.expect(ctx.body.slice().len != 0);
    op.cancel();
    _ = resolver.runtime_gate.close();
    resolver.runtime_gate.waitDrained();
    try std.testing.expectEqual(@as(usize, 0), resolver.snapshotMetrics().inflight);
    resolver.deinit();
    deinitialized = true;
    try std.testing.expectEqual(@as(u64, 1), resolver.success_total.load(.acquire));
}

test "upstream.resolver: submitRuntimeAsync rejects with UpstreamBusy when known peer stream capacity is saturated" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{
        .delay_ns = 5 * std.time.ns_per_s,
        .peer_stream_capacity = 1,
    };
    defer fake_driver.asDriver().deinit();
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-direct-saturated",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2225, "mux-direct-saturated.test", 1);
    defer allocator.free(packet);

    var first_ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var first = try resolver.submitRuntimeAsync(.{
        .name = "mux-direct-saturated.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'M', 'U', 'X', 'B', 'U', 'S', 'Y', '1' },
        .generation = 25,
        .completion_ctx = &first_ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    defer first.cancel();

    var second_ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    try std.testing.expectError(error.UpstreamBusy, resolver.submitRuntimeAsync(.{
        .name = "mux-direct-saturated.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'M', 'U', 'X', 'B', 'U', 'S', 'Y', '2' },
        .generation = 26,
        .completion_ctx = &second_ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    }));

    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(@as(usize, 1), snapshot.inflight);
    try std.testing.expectEqual(@as(u64, 1), snapshot.budget_rejected_total);
}

test "upstream.resolver: owner-loop submit failure completes and releases budgets" {
    const allocator = std.testing.allocator;
    var fake_driver = FakeLaneOwningAsyncDriver{
        .allocator = allocator,
        .owned_query = try allocator.dupe(u8, "occupied"),
    };
    defer fake_driver.cleanup();
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-submit-failure",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2251, "mux-submit-failure.test", 1);
    defer allocator.free(packet);
    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try resolver.submitRuntimeAsync(.{
        .name = "mux-submit-failure.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "MUXFAIL2".*,
        .generation = 27,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    try waitResolverDirectAsync(&ctx, &op);

    try std.testing.expectEqual(error.OutOfMemory, ctx.err.?);
    _ = resolver.runtime_gate.close();
    resolver.runtime_gate.waitDrained();
    try std.testing.expectEqual(@as(usize, 0), resolver.snapshotMetrics().inflight);
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_gate.users());
    try std.testing.expectEqual(@as(u32, 0), resolver.circuit_half_open_inflight.load(.acquire));
}

test "upstream.resolver: submitRuntimeAsync keeps query after caller frees packet" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-direct-owned-query",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2220, "mux-owned-query.test", 1);
    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try resolver.submitRuntimeAsync(.{
        .name = "mux-owned-query.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'M', 'U', 'X', 'O', 'W', 'N', '0', '2' },
        .generation = 20,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    allocator.free(packet);

    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();
    op.cancel();

    try std.testing.expect(ctx.err == null);
    try std.testing.expectEqual(@as(u64, 20), ctx.generation);
    try std.testing.expect(ctx.body.slice().len != 0);
}

test "upstream.resolver: submitRuntimeAsync cancel delivers canceled completion" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-direct-cancel",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2222, "mux-direct-cancel.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try resolver.submitRuntimeAsync(.{
        .name = "mux-direct-cancel.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'M', 'U', 'X', 'R', 'C', 'A', 'N', '1' },
        .generation = 22,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });

    op.cancel();
    op.cancel();

    try waitResolverDirectAsync(&ctx, &op);
    try std.testing.expectEqual(error.Canceled, ctx.err.?);
    try std.testing.expectEqual(@as(u64, 22), ctx.generation);
    _ = resolver.runtime_gate.close();
    resolver.runtime_gate.waitDrained();
    try std.testing.expectEqual(@as(usize, 0), resolver.snapshotMetrics().inflight);
    try std.testing.expectEqual(@as(u64, 1), resolver.snapshotMetrics().canceled_total);
}

test "upstream.resolver: publish-time cancellation cannot race completion" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-publish-cancel",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2226, "mux-publish-cancel.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{ .cancel_on_publish = true };
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try resolver.submitRuntimeAsync(.{
        .name = "mux-publish-cancel.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'M', 'U', 'X', 'P', 'U', 'B', 'C', '1' },
        .generation = 26,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
        .operation_sink = .{ .ctx = &ctx, .publish = ResolverDirectAsyncCtx.publish },
    });

    try waitResolverDirectAsync(&ctx, &op);
    try std.testing.expect(ctx.completion_saw_publish);
    try std.testing.expectEqual(error.Canceled, ctx.err.?);
    _ = resolver.runtime_gate.close();
    resolver.runtime_gate.waitDrained();
    try std.testing.expectEqual(@as(usize, 0), resolver.snapshotMetrics().inflight);
}

test "upstream.resolver: submitRuntimeAsync deinit drops pending sink as canceled" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-direct-shutdown",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    var deinitialized = false;
    defer if (!deinitialized) resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x2221, "mux-direct-shutdown.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    const op = try resolver.submitRuntimeAsync(.{
        .name = "mux-direct-shutdown.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'M', 'U', 'X', 'R', 'S', 'T', 'P', '1' },
        .generation = 21,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    _ = op;

    resolver.deinit();
    deinitialized = true;

    try std.testing.expect(ctx.done.isSet());
    try std.testing.expectEqual(error.Canceled, ctx.err.?);
    try std.testing.expectEqual(@as(u64, 21), ctx.generation);
}

test "upstream.server: submitAsync forwards runtime completion" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var server = upstreams.Server{
        .name = "server-direct",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "server-direct",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    var deinitialized = false;
    defer if (!deinitialized) server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2223, "server-direct.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&server) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try server.submitAsync(.{
        .name = "server-direct.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'S', 'R', 'V', 'D', 'I', 'R', '0', '1' },
        .generation = 23,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });

    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();

    try std.testing.expect(ctx.err == null);
    try std.testing.expectEqual(@as(u64, 23), ctx.generation);
    try std.testing.expect(ctx.body.slice().len != 0);
    op.cancel();
    server.deinit();
    deinitialized = true;
    try std.testing.expectEqual(@as(u64, 1), server.resolver.success_total.load(.acquire));
}

test "upstream.server: submitAsync rejects expired deadline before driver submit" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var server = upstreams.Server{
        .name = "async-expired-server",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "async-expired-server",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2232, "async-expired.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&server) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    try std.testing.expectError(error.Timeout, server.submitAsync(.{
        .name = "async-expired.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'S', 'R', 'V', 'E', 'X', 'P', '0', '1' },
        .deadline_ns = compat_time.monotonicNs() -| 1,
        .generation = 82,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    }));

    try std.testing.expect(!ctx.done.isSet());
    try std.testing.expectEqual(@as(usize, 0), fake_driver.submit_count);
    try std.testing.expectEqual(@as(usize, 0), server.resolver.snapshotMetrics().inflight);
}

test "upstream.server: submitAsync supports udp owner loop instead of blocking caller" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var server = upstreams.Server{
        .name = "server-udp-async",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "server-udp-async",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .udp,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2224, "server-udp-async.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&server) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try server.submitAsync(.{
        .name = "server-udp-async.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'S', 'R', 'V', 'U', 'D', 'P', '0', '1' },
        .generation = 24,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
        .operation_sink = .{ .ctx = &ctx, .publish = ResolverDirectAsyncCtx.publish },
    });

    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();

    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.completion_saw_publish);
    try std.testing.expectEqual(@as(u64, 24), ctx.generation);
    try std.testing.expect(ctx.body.slice().len != 0);
}

test "upstream.server: submitAsync supports tcp owner loop instead of blocking fallback" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var server = upstreams.Server{
        .name = "server-tcp-async",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "server-tcp-async",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 1,
            .protocol_type = .tcp,
            .timeout_ms = 500,
        },
    };
    var deinitialized = false;
    defer if (!deinitialized) server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2225, "server-tcp-async.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&server) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try server.submitAsync(.{
        .name = "server-tcp-async.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'S', 'R', 'V', 'T', 'C', 'P', '0', '1' },
        .generation = 25,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
        .operation_sink = .{ .ctx = &ctx, .publish = ResolverDirectAsyncCtx.publish },
    });

    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();

    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.completion_saw_publish);
    try std.testing.expectEqual(@as(u64, 25), ctx.generation);
    try std.testing.expect(ctx.body.slice().len != 0);
    server.deinit();
    deinitialized = true;
    try std.testing.expectEqual(@as(u64, 1), server.resolver.success_total.load(.acquire));
}

test "query.operation: submitPendingUpstream resumes successful upstream completion" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var server = upstreams.Server{
        .name = "query-op-server",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "query-op-server",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .udp,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2230, "query-op-submit.test", 1);

    var ctx = QueryOperationAsyncCtx{};
    var op = query_operation.Operation.init();
    defer op.deinit();
    try upstream_blocking.prepare(&server);
    const pending = try startQueryOperationPending(&op, .{ .server = &server }, packet, [_]u8{ 'Q', 'O', 'P', 'U', 'D', 'P', '0', '1' }, &ctx, allocator);
    try op.submitPendingUpstream(pending);
    allocator.free(packet);

    try waitQueryOperationAsync(&ctx, &op);
    var result = op.resumeUpstream(ctx.generation, ctx.takeCompletion());
    defer result.deinit();

    switch (result) {
        .final_response => |*resp| try std.testing.expect(resp.body.slice().len != 0),
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 1), ctx.generation);
    try std.testing.expectEqual(@as(usize, 1), fake_driver.submit_count);
}

test "query.operation: fixed owner handles success cancellation and another success" {
    const allocator = std.testing.allocator;
    var driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = upstreams.Server{
        .name = "query-op-rebuild",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "query-op-rebuild",
            .allocator = allocator,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();
    const packet = try buildDnsQuery(allocator, 0x2251, "query-op-rebuild.test", 1);
    defer allocator.free(packet);
    for ([_]bool{ false, true, false }) |cancel| {
        driver.delay_ns = if (cancel) std.time.ns_per_s else 0;
        server.resolver.async_drivers = &drivers;
        var ctx = QueryOperationAsyncCtx{};
        defer ctx.completion.deinit();
        var op = query_operation.Operation.init();
        defer op.deinit();
        try upstream_blocking.prepare(&server);
        const pending = try startQueryOperationPending(&op, .{ .server = &server }, packet, "REBUILD1".*, &ctx, allocator);
        try op.submitPendingUpstream(pending);
        if (cancel) op.cancel();
        try waitQueryOperationAsync(&ctx, &op);
        var result = op.resumeUpstream(ctx.generation, ctx.takeCompletion());
        defer result.deinit();
        if (cancel) {
            try std.testing.expect(std.meta.activeTag(result) == .drop);
        } else switch (result) {
            .final_response => |response| try std.testing.expect(response.body.slice().len != 0),
            else => return error.UnexpectedResult,
        }
        const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
        while (server.resolver.runtime_gate.users() != 0 or server.resolver.runtime_lanes[0].inflight() != 0) {
            if (compat_time.monotonicNs() >= deadline) return error.Timeout;
            std.Thread.yield() catch {};
        }
        try std.testing.expectEqual(@as(usize, 1), server.resolver.runtime_controls.len);
        op.cancel();
    }
}

test "query.operation: submitPendingUpstream validates resumed upstream response" {
    const allocator = std.testing.allocator;

    const other_packet = try buildDnsQuery(allocator, 0x2233, "query-op-other.test", 1);
    defer allocator.free(other_packet);

    var fake_driver = FakeMultiplexAsyncDriver{ .response_query_override = other_packet };
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var server = upstreams.Server{
        .name = "query-op-validate",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "query-op-validate",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2233, "query-op-validate.test", 1);

    var ctx = QueryOperationAsyncCtx{};
    var op = query_operation.Operation.init();
    defer op.deinit();
    try upstream_blocking.prepare(&server);
    const pending = try startQueryOperationPending(&op, .{ .server = &server }, packet, [_]u8{ 'Q', 'O', 'P', 'V', 'A', 'L', '0', '1' }, &ctx, allocator);
    try op.submitPendingUpstream(pending);
    allocator.free(packet);

    try waitQueryOperationAsync(&ctx, &op);
    var result = op.resumeUpstream(ctx.generation, ctx.takeCompletion());
    defer result.deinit();

    switch (result) {
        .failed => |err| try std.testing.expectEqual(error.InvalidUpstreamResponse, err),
        else => return error.UnexpectedResult,
    }
    const metrics = server.snapshotMetrics();
    try std.testing.expectEqual(@as(u64, 0), metrics.success_total);
    try std.testing.expectEqual(@as(u64, 1), metrics.failures_total);
}

test "query.operation: submitPendingUpstream cancel resumes as drop" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var server = upstreams.Server{
        .name = "query-op-cancel",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "query-op-cancel",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2231, "query-op-cancel.test", 1);
    defer allocator.free(packet);

    var ctx = QueryOperationAsyncCtx{};
    var op = query_operation.Operation.init();
    defer op.deinit();
    try upstream_blocking.prepare(&server);
    const pending = try startQueryOperationPending(&op, .{ .server = &server }, packet, [_]u8{ 'Q', 'O', 'P', 'C', 'A', 'N', '0', '1' }, &ctx, allocator);
    try op.submitPendingUpstream(pending);

    op.cancel();
    try waitQueryOperationAsync(&ctx, &op);
    var result = op.resumeUpstream(ctx.generation, ctx.takeCompletion());
    defer result.deinit();

    try std.testing.expect(std.meta.activeTag(result) == .drop);
    try std.testing.expectEqual(@as(u64, 1), ctx.generation);
}

test "query.operation: submitPendingUpstream returns submit failure" {
    const allocator = std.testing.allocator;

    var server = upstreams.Server{
        .name = "query-op-exclusive",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "query-op-exclusive",
            .allocator = allocator,
            .async_drivers = null,
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .tcp,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();

    const packet = try buildDnsQuery(allocator, 0x2232, "query-op-exclusive.test", 1);
    defer allocator.free(packet);

    var ctx = QueryOperationAsyncCtx{};
    var op = query_operation.Operation.init();
    defer op.deinit();
    const pending = try startQueryOperationPending(&op, .{ .server = &server }, packet, [_]u8{ 'Q', 'O', 'P', 'E', 'X', 'C', '0', '1' }, &ctx, allocator);
    try std.testing.expectError(error.ProtocolHandlerNotInitialized, op.submitPendingUpstream(pending));

    op.cancel();
    try std.testing.expect(!ctx.done.isSet());
}

test "upstream.group: submitAsync forwards selected server member" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var fake_driver2 = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{fake_driver2.asDriver()};
    var server = upstreams.Server{
        .name = "group-member",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-member",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();
    var server2 = upstreams.Server{
        .name = "group-member-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-member-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "two-member-group", allocator, members[0..], .round_robin);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x2224, "group-direct.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-direct.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'D', 'I', 'R', '0', '1' },
        .generation = 24,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });

    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();

    const snapshot = try group.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);

    try std.testing.expect(ctx.err == null);
    try std.testing.expectEqual(@as(u64, 24), ctx.generation);
    try std.testing.expect(ctx.body.slice().len != 0);
    op.cancel();
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
    try std.testing.expectEqual(@as(u64, 1), snapshot.requests_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[0].selected_total);
}

test "upstream.group: submitAsync failover tries next member after failure" {
    const allocator = std.testing.allocator;

    var failing_driver = FakeErrorAsyncDriver{ .err = error.FakeUpstreamFailed };
    var ok_driver = FakeMultiplexAsyncDriver{};
    var failing_drivers = [_]async_driver_mod.AsyncDriver{failing_driver.asDriver()};
    var ok_drivers = [_]async_driver_mod.AsyncDriver{ok_driver.asDriver()};
    var failing_server = upstreams.Server{
        .name = "group-failover-fail",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-failover-fail",
            .allocator = allocator,
            .async_drivers = failing_drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer failing_server.deinit();
    var ok_server = upstreams.Server{
        .name = "group-failover-ok",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-failover-ok",
            .allocator = allocator,
            .async_drivers = ok_drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer ok_server.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &failing_server }, .{ .server = &ok_server } };
    var group = try upstreams.Group.init(std.testing.io, "failover-group", allocator, members[0..], .failover);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x222a, "group-failover.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-failover.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'F', 'O', '0', '0', '1' },
        .generation = 32,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
        .operation_sink = .{ .ctx = &ctx, .publish = ResolverDirectAsyncCtx.publish },
    });
    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();
    op.cancel();

    const snapshot = try group.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);

    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.completion_saw_publish);
    try std.testing.expect(ctx.body.slice().len != 0);
    try std.testing.expectEqual(@as(usize, 1), ok_driver.submit_count);
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[0].selected_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[1].selected_total);
}

test "upstream.group: submitAsync failover rejects expired deadline without member submit" {
    const allocator = std.testing.allocator;

    var driver1 = FakeMultiplexAsyncDriver{};
    var driver2 = FakeMultiplexAsyncDriver{};
    var drivers1 = [_]async_driver_mod.AsyncDriver{driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{driver2.asDriver()};
    var server1 = upstreams.Server{
        .name = "group-expired-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-expired-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-expired-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-expired-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "failover-expired-group", allocator, members[0..], .failover);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x2233, "group-expired.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    try std.testing.expectError(error.Timeout, group.submitAsync(.{
        .name = "group-expired.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'E', 'X', 'P', '0', '1' },
        .deadline_ns = compat_time.monotonicNs() -| 1,
        .generation = 83,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    }));

    try std.testing.expect(!ctx.done.isSet());
    try std.testing.expectEqual(@as(usize, 0), driver1.submit_count);
    try std.testing.expectEqual(@as(usize, 0), driver2.submit_count);
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
}

test "upstream.group: submitAsync race rejects expired deadline without retaining context" {
    const allocator = std.testing.allocator;

    var driver1 = FakeMultiplexAsyncDriver{};
    var driver2 = FakeMultiplexAsyncDriver{};
    var drivers1 = [_]async_driver_mod.AsyncDriver{driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{driver2.asDriver()};
    var server1 = upstreams.Server{
        .name = "group-race-expired-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-expired-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-race-expired-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-expired-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "race-expired-group", allocator, members[0..], .race);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x2234, "group-race-expired.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    try std.testing.expectError(error.Timeout, group.submitAsync(.{
        .name = "group-race-expired.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'R', 'E', 'X', 'P', '1' },
        .deadline_ns = compat_time.monotonicNs() -| 1,
        .generation = 84,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    }));

    try std.testing.expect(!ctx.done.isSet());
    try std.testing.expectEqual(@as(usize, 0), driver1.submit_count);
    try std.testing.expectEqual(@as(usize, 0), driver2.submit_count);
    try std.testing.expectEqual(@as(usize, 0), group.race_async_ops.count());
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
}

test "upstream.group: submitAsync failover cancel stops current member only" {
    const allocator = std.testing.allocator;

    var slow_driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var next_driver = FakeMultiplexAsyncDriver{};
    var slow_drivers = [_]async_driver_mod.AsyncDriver{slow_driver.asDriver()};
    var next_drivers = [_]async_driver_mod.AsyncDriver{next_driver.asDriver()};
    var slow_server = upstreams.Server{
        .name = "group-failover-slow",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-failover-slow",
            .allocator = allocator,
            .async_drivers = slow_drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer slow_server.deinit();
    var next_server = upstreams.Server{
        .name = "group-failover-next",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-failover-next",
            .allocator = allocator,
            .async_drivers = next_drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer next_server.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &slow_server }, .{ .server = &next_server } };
    var group = try upstreams.Group.init(std.testing.io, "failover-cancel-group", allocator, members[0..], .failover);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x222b, "group-failover-cancel.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-failover-cancel.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'F', 'O', 'C', '0', '1' },
        .generation = 33,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });

    op.cancel();
    op.cancel();

    try waitResolverDirectAsync(&ctx, &op);
    try std.testing.expectEqual(error.Canceled, ctx.err.?);
    try std.testing.expectEqual(@as(usize, 0), next_driver.submit_count);
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
}

test "upstream.group: submitAsync race first success cancels loser" {
    const allocator = std.testing.allocator;

    var fast_driver = FakeMultiplexAsyncDriver{};
    var slow_driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var fast_drivers = [_]async_driver_mod.AsyncDriver{fast_driver.asDriver()};
    var slow_drivers = [_]async_driver_mod.AsyncDriver{slow_driver.asDriver()};
    var fast_server = upstreams.Server{
        .name = "group-race-fast",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-fast",
            .allocator = allocator,
            .async_drivers = fast_drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer fast_server.deinit();
    var slow_server = upstreams.Server{
        .name = "group-race-slow",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-slow",
            .allocator = allocator,
            .async_drivers = slow_drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer slow_server.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &fast_server }, .{ .server = &slow_server } };
    var group = try upstreams.Group.init(std.testing.io, "race-group", allocator, members[0..], .race);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x222c, "group-race.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-race.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'R', 'A', 'C', '0', '1' },
        .generation = 34,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
        .operation_sink = .{ .ctx = &ctx, .publish = ResolverDirectAsyncCtx.publish },
    });
    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();
    op.cancel();

    const snapshot = try group.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);

    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.completion_saw_publish);
    try std.testing.expect(ctx.body.slice().len != 0);
    try std.testing.expectEqual(@as(usize, 1), fast_driver.submit_count);
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
    try std.testing.expectEqual(@as(u64, 1), snapshot.race_winner_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.race_canceled_total);
}

test "upstream.group: submitAsync race cancel stops active members once" {
    const allocator = std.testing.allocator;

    var slow_driver1 = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var slow_driver2 = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var drivers1 = [_]async_driver_mod.AsyncDriver{slow_driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{slow_driver2.asDriver()};
    defer drivers1[0].deinit();
    defer drivers2[0].deinit();
    var server1 = upstreams.Server{
        .name = "group-race-cancel-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-cancel-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-race-cancel-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-cancel-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "race-cancel-group", allocator, members[0..], .race);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x222e, "group-race-cancel.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-race-cancel.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'R', 'A', 'C', 'N', '1' },
        .generation = 36,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });

    op.cancel();
    op.cancel();

    try waitResolverDirectAsync(&ctx, &op);
    const snapshot = try group.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);

    try std.testing.expectEqual(error.Canceled, ctx.err.?);
    try std.testing.expectEqual(@as(u64, 2), snapshot.race_submitted_total);
    try std.testing.expectEqual(@as(usize, 2), snapshot.race_last_parallelism);
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
}

test "upstream.group: submitAsync race reports failure when all members fail" {
    const allocator = std.testing.allocator;

    var driver1 = FakeErrorAsyncDriver{ .err = error.FakeUpstreamFailed };
    var driver2 = FakeErrorAsyncDriver{ .err = error.FakeUpstreamFailed };
    var drivers1 = [_]async_driver_mod.AsyncDriver{driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{driver2.asDriver()};
    var server1 = upstreams.Server{
        .name = "group-race-fail-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-fail-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-race-fail-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-race-fail-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "race-fail-group", allocator, members[0..], .race);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x222d, "group-race-fail.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-race-fail.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'R', 'A', 'F', '0', '1' },
        .generation = 35,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    try waitResolverDirectAsync(&ctx, &op);
    op.cancel();

    try std.testing.expectEqual(error.AllUpstreamsFailed, ctx.err.?);
    waitGroupDrain(&group);
    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
}

test "upstream.group: submitAsync round_robin alternates server members" {
    const allocator = std.testing.allocator;

    var fake_driver1 = FakeMultiplexAsyncDriver{};
    var fake_driver2 = FakeMultiplexAsyncDriver{};
    var drivers1 = [_]async_driver_mod.AsyncDriver{fake_driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{fake_driver2.asDriver()};
    var server1 = upstreams.Server{
        .name = "group-rr-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-rr-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-rr-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-rr-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "rr-group", allocator, members[0..], .round_robin);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x2226, "group-rr.test", 1);
    defer allocator.free(packet);

    var ctx1 = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op1 = try group.submitAsync(.{
        .name = "group-rr.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'R', 'R', '0', '0', '1' },
        .generation = 26,
        .completion_ctx = &ctx1,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    try waitResolverDirectAsync(&ctx1, &op1);
    defer ctx1.body.deinit();
    op1.cancel();

    var ctx2 = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op2 = try group.submitAsync(.{
        .name = "group-rr.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'R', 'R', '0', '0', '2' },
        .generation = 27,
        .completion_ctx = &ctx2,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    try waitResolverDirectAsync(&ctx2, &op2);
    defer ctx2.body.deinit();
    op2.cancel();

    const snapshot = try group.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);

    try std.testing.expect(ctx1.err == null);
    try std.testing.expect(ctx2.err == null);
    try std.testing.expectEqual(@as(usize, 1), fake_driver1.submit_count);
    try std.testing.expectEqual(@as(usize, 1), fake_driver2.submit_count);
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[0].selected_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[1].selected_total);
}

test "upstream.group: submitAsync least_inflight chooses lowest counter" {
    const allocator = std.testing.allocator;

    var fake_driver1 = FakeMultiplexAsyncDriver{};
    var fake_driver2 = FakeMultiplexAsyncDriver{};
    var drivers1 = [_]async_driver_mod.AsyncDriver{fake_driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{fake_driver2.asDriver()};
    var server1 = upstreams.Server{
        .name = "group-li-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-li-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-li-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-li-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "li-group", allocator, members[0..], .least_inflight);
    defer group.deinit();
    group.strategy_ctx.least_inflight.active_requests[0].value.store(5, .release);
    group.strategy_ctx.least_inflight.active_requests[1].value.store(0, .release);

    const packet = try buildDnsQuery(allocator, 0x2227, "group-li.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-li.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'L', 'I', '0', '0', '1' },
        .generation = 28,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
        .operation_sink = .{ .ctx = &ctx, .publish = ResolverDirectAsyncCtx.publish },
    });
    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();
    op.cancel();
    waitGroupDrain(&group);

    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.completion_saw_publish);
    try std.testing.expectEqual(@as(usize, 0), fake_driver1.submit_count);
    try std.testing.expectEqual(@as(usize, 1), fake_driver2.submit_count);
    try std.testing.expectEqual(@as(u32, 5), group.strategy_ctx.least_inflight.active_requests[0].value.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), group.strategy_ctx.least_inflight.active_requests[1].value.load(.acquire));
}

test "upstream.group: submitAsync qname_hash keeps same member for same name" {
    const allocator = std.testing.allocator;

    var fake_driver1 = FakeMultiplexAsyncDriver{};
    var fake_driver2 = FakeMultiplexAsyncDriver{};
    var drivers1 = [_]async_driver_mod.AsyncDriver{fake_driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{fake_driver2.asDriver()};
    var server1 = upstreams.Server{
        .name = "group-hash-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-hash-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-hash-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-hash-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "hash-group", allocator, members[0..], .qname_hash);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x2229, "group-hash.test", 1);
    defer allocator.free(packet);

    var ctx1 = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op1 = try group.submitAsync(.{
        .name = "group-hash.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'H', 'A', '0', '0', '1' },
        .generation = 30,
        .completion_ctx = &ctx1,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    try waitResolverDirectAsync(&ctx1, &op1);
    defer ctx1.body.deinit();
    op1.cancel();

    var ctx2 = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op2 = try group.submitAsync(.{
        .name = "group-hash.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'H', 'A', '0', '0', '2' },
        .generation = 31,
        .completion_ctx = &ctx2,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    try waitResolverDirectAsync(&ctx2, &op2);
    defer ctx2.body.deinit();
    op2.cancel();

    try std.testing.expect(ctx1.err == null);
    try std.testing.expect(ctx2.err == null);
    try std.testing.expect(
        (fake_driver1.submit_count == 2 and fake_driver2.submit_count == 0) or
            (fake_driver1.submit_count == 0 and fake_driver2.submit_count == 2),
    );
}

test "upstream.group: submitAsync adaptive_score chooses lowest score" {
    const allocator = std.testing.allocator;

    var fake_driver1 = FakeMultiplexAsyncDriver{};
    var fake_driver2 = FakeMultiplexAsyncDriver{};
    var drivers1 = [_]async_driver_mod.AsyncDriver{fake_driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{fake_driver2.asDriver()};
    var server1 = upstreams.Server{
        .name = "group-ad-1",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-ad-1",
            .allocator = allocator,
            .async_drivers = drivers1[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server1.deinit();
    var server2 = upstreams.Server{
        .name = "group-ad-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "group-ad-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server1 }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "ad-group", allocator, members[0..], .adaptive_score);
    defer group.deinit();
    group.strategy_ctx.adaptive_score.stats[0].total_queries.store(100, .release);
    group.strategy_ctx.adaptive_score.stats[0].successful_queries.store(100, .release);
    group.strategy_ctx.adaptive_score.stats[0].ewma_latency_x1024.store(512_000, .release);
    group.strategy_ctx.adaptive_score.stats[1].total_queries.store(100, .release);
    group.strategy_ctx.adaptive_score.stats[1].successful_queries.store(100, .release);
    group.strategy_ctx.adaptive_score.stats[1].ewma_latency_x1024.store(10_240, .release);

    const packet = try buildDnsQuery(allocator, 0x2228, "group-ad.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    upstream_blocking.prepare(&group) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try group.submitAsync(.{
        .name = "group-ad.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'G', 'R', 'P', 'A', 'D', '0', '0', '1' },
        .generation = 29,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });
    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();
    op.cancel();
    waitGroupDrain(&group);

    try std.testing.expect(ctx.err == null);
    try std.testing.expectEqual(@as(usize, 0), fake_driver1.submit_count);
    try std.testing.expectEqual(@as(usize, 1), fake_driver2.submit_count);
    try std.testing.expectEqual(@as(u64, 101), group.strategy_ctx.adaptive_score.stats[1].total_queries.load(.acquire));
}

test "upstream.Upstream: submitAsync dispatches through group boundary" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{};
    var fake_driver2 = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{fake_driver2.asDriver()};
    var server = upstreams.Server{
        .name = "upstream-member",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "upstream-member",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server.deinit();
    var server2 = upstreams.Server{
        .name = "upstream-member-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "upstream-member-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = 8,
            .protocol_type = .doh2,
            .timeout_ms = 500,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "upstream-group", allocator, members[0..], .round_robin);
    defer group.deinit();

    const packet = try buildDnsQuery(allocator, 0x2225, "upstream-direct.test", 1);
    defer allocator.free(packet);

    var ctx = ResolverDirectAsyncCtx{};
    const target = upstreams.Upstream{ .group = &group };
    upstream_blocking.prepare(&target) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try target.submitAsync(.{
        .name = "upstream-direct.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = [_]u8{ 'U', 'P', 'S', 'D', 'I', 'R', '0', '1' },
        .generation = 25,
        .completion_ctx = &ctx,
        .completion_fn = ResolverDirectAsyncCtx.complete,
    });

    try waitResolverDirectAsync(&ctx, &op);
    defer ctx.body.deinit();

    try std.testing.expect(ctx.err == null);
    try std.testing.expectEqual(@as(u64, 25), ctx.generation);
    try std.testing.expect(ctx.body.slice().len != 0);
    op.cancel();
}

test "upstream.resolver: runtime lane cancel before owner drain discards queued submit" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2215, "mux-cancel-queued.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2215;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXCAN02".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &sink);

    lane.cancel(token);
    try std.testing.expectEqual(@as(usize, 1), lane.entry_count);
    try std.testing.expect(lane.controls.canceledLocked(lane.storage.entries.get(token).?.receiver.ticket));
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    try std.testing.expectEqual(@as(usize, 1), lane.inflight());

    const needs_driver_progress = lane.drainControlQueues(allocator);
    try std.testing.expect(!needs_driver_progress);
    try std.testing.expectEqual(@as(usize, 0), lane.entry_count);
    try std.testing.expectEqual(@as(usize, 0), fake_driver.submit_count);
}

test "upstream.resolver: runtime lane direct sinks receive batched completions" {
    const allocator = std.testing.allocator;

    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet_a = try buildDnsQuery(allocator, 0x2220, "mux-batch-a.test", 1);
    defer allocator.free(packet_a);
    const packet_b = try buildDnsQuery(allocator, 0x2221, "mux-batch-b.test", 1);
    defer allocator.free(packet_b);

    const token_a: internal_async_driver_mod.QueryToken = 2220;
    const token_b: internal_async_driver_mod.QueryToken = 2221;
    var sink_a = DirectCompletionSink{ .allocator = allocator };
    var sink_b = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token_a, "MUXBAT01".*, packet_a, compat_time.monotonicNs() + std.time.ns_per_s, &sink_a);
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token_b, "MUXBAT02".*, packet_b, compat_time.monotonicNs() + std.time.ns_per_s, &sink_b);

    try std.testing.expect(lane.drainControlQueues(allocator));
    try std.testing.expectEqual(@as(usize, 2), fake_driver.submit_count);

    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try lane.driveOwned(compat_time.monotonicNs(), .{}, allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), sink_a.seen);
    try std.testing.expectEqual(@as(usize, 1), sink_b.seen);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: runtime upstream uses fixed lanes after negotiated peer capacity saturates" {
    const allocator = std.testing.allocator;

    var driver_a = FakeMultiplexAsyncDriver{ .delay_ns = 40 * std.time.ns_per_ms, .peer_stream_capacity = 1 };
    var driver_b = FakeMultiplexAsyncDriver{ .delay_ns = 40 * std.time.ns_per_ms, .peer_stream_capacity = 1 };
    var driver_c = FakeMultiplexAsyncDriver{ .delay_ns = 40 * std.time.ns_per_ms, .peer_stream_capacity = 1 };
    var drivers = [_]async_driver_mod.AsyncDriver{
        driver_a.asDriver(),
        driver_b.asDriver(),
        driver_c.asDriver(),
    };
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-budgeted",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x3301, "mux-budget.test", 1);
    defer allocator.free(packet);

    const QueryCtx = struct {
        resolver: *upstreams.ProtocolResolver,
        allocator: std.mem.Allocator,
        packet: []const u8,
        request_id: []const u8,
        response: ?upstreams.OwnedQueryResponse = null,
        err: ?anyerror = null,
    };

    var ctx1 = QueryCtx{ .resolver = &resolver, .allocator = allocator, .packet = packet, .request_id = "mux-budget-1" };
    var ctx2 = QueryCtx{ .resolver = &resolver, .allocator = allocator, .packet = packet, .request_id = "mux-budget-2" };

    const worker = struct {
        fn run(ctx: *QueryCtx) void {
            ctx.response = upstream_blocking.queryBlocking(ctx.resolver, "mux-budget.test", 1, ctx.packet, ctx.request_id, null) catch |err| {
                ctx.err = err;
                return;
            };
        }
    };

    defer if (ctx1.response) |*resp| resp.deinit();
    defer if (ctx2.response) |*resp| resp.deinit();
    {
        const t1 = try std.Thread.spawn(.{}, worker.run, .{&ctx1});
        defer t1.join();
        const t2 = try std.Thread.spawn(.{}, worker.run, .{&ctx2});
        defer t2.join();
    }

    try std.testing.expect(ctx1.err == null);
    try std.testing.expect(ctx2.err == null);
    try std.testing.expectEqual(@as(usize, 1), driver_a.peer_stream_capacity);
    try std.testing.expect(driver_b.submit_count > 0 or driver_c.submit_count > 0);

    const snapshot = resolver.snapshotMetrics();
    try std.testing.expect(snapshot.target_concurrency >= snapshot.transport_peer_stream_capacity_total);
    try std.testing.expect(snapshot.transport_peer_stream_capacity_total >= snapshot.transport_connection_budget_target);
    try std.testing.expect(snapshot.transport_peer_capacity_known_lanes >= 2);
}

test "upstream.resolver: repeated timeouts do not shrink runtime query budget" {
    const allocator = std.testing.allocator;

    var driver = FakeMultiplexAsyncDriver{
        .delay_ns = 80 * std.time.ns_per_ms,
    };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-timeout-shrink",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 10,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x3501, "mux-timeout.test", 1);
    defer allocator.free(packet);

    var attempts: usize = 0;
    while (attempts < 4) : (attempts += 1) {
        try std.testing.expectError(error.Timeout, upstream_blocking.queryBlocking(&resolver, "mux-timeout.test", 1, packet, "mux-timeout", null));
    }

    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(@as(usize, 8), snapshot.target_concurrency);
    try std.testing.expect(snapshot.timeout_total >= 4);
    try std.testing.expect(snapshot.transport_peer_stream_capacity_total >= snapshot.transport_connection_budget_target);
    try std.testing.expect(snapshot.transport_peer_capacity_known_lanes >= 1);
}

test "upstream.resolver: runtime lane selection prefers cached lane metrics" {
    const allocator = std.testing.allocator;

    var driver_a = FakeMultiplexAsyncDriver{};
    var driver_b = FakeMultiplexAsyncDriver{};
    var driver_c = FakeMultiplexAsyncDriver{};
    var driver_d = FakeMultiplexAsyncDriver{};
    var driver_e = FakeMultiplexAsyncDriver{};
    var driver_f = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{
        driver_a.asDriver(),
        driver_b.asDriver(),
        driver_c.asDriver(),
        driver_d.asDriver(),
        driver_e.asDriver(),
        driver_f.asDriver(),
    };
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-cached-metrics",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 32,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x3344, "mux-cached.test", 1);
    defer allocator.free(packet);

    var response = try upstream_blocking.queryBlocking(&resolver, "mux-cached.test", 1, packet, "mux-cache", null);
    defer response.deinit();

    const total_metrics_calls = driver_a.metrics_calls.load(.seq_cst) +
        driver_b.metrics_calls.load(.seq_cst) +
        driver_c.metrics_calls.load(.seq_cst) +
        driver_d.metrics_calls.load(.seq_cst) +
        driver_e.metrics_calls.load(.seq_cst) +
        driver_f.metrics_calls.load(.seq_cst);

    // 中文说明：lane 初始化和 owner-thread drive 仍会刷新 driver metrics，
    // 但查询线程选择 lane 时不再按每条 lane 直接读取 live metrics。
    try std.testing.expect(total_metrics_calls >= 1);
    try std.testing.expect(total_metrics_calls <= drivers.len + 2);
}

test "upstream.resolver: transport failure classification records specific counters" {
    const allocator = std.testing.allocator;

    const cases = [_]struct {
        err: anyerror,
        fd_total: u64,
        system_fd_total: u64,
        socket_total: u64,
        overload_total: u64,
        other_total: u64,
    }{
        .{ .err = error.ProcessFdQuotaExceeded, .fd_total = 1, .system_fd_total = 0, .socket_total = 0, .overload_total = 0, .other_total = 0 },
        .{ .err = error.SystemFdQuotaExceeded, .fd_total = 0, .system_fd_total = 1, .socket_total = 0, .overload_total = 0, .other_total = 0 },
        .{ .err = error.SystemResources, .fd_total = 0, .system_fd_total = 0, .socket_total = 1, .overload_total = 0, .other_total = 0 },
        .{ .err = error.HttpError, .fd_total = 0, .system_fd_total = 0, .socket_total = 0, .overload_total = 1, .other_total = 0 },
        .{ .err = error.ConnectionRefused, .fd_total = 0, .system_fd_total = 0, .socket_total = 0, .overload_total = 0, .other_total = 1 },
    };

    inline for (cases) |case| {
        var driver = FakeErrorAsyncDriver{ .err = case.err };
        var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
        var resolver = upstreams.ProtocolResolver{
            .workers = 1,
            .name = "mux-error-class",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
            .protocol_type = .udp,
            .timeout_ms = 50,
        };
        defer resolver.deinit();

        const packet = try buildDnsQuery(allocator, 0x3601, "mux-error.test", 1);
        defer allocator.free(packet);

        try std.testing.expectError(case.err, upstream_blocking.queryBlocking(&resolver, "mux-error.test", 1, packet, "mux-err", null));

        const snapshot = resolver.snapshotMetrics();
        try std.testing.expectEqual(case.fd_total, snapshot.fd_quota_exceeded_total);
        try std.testing.expectEqual(case.system_fd_total, snapshot.system_fd_quota_exceeded_total);
        try std.testing.expectEqual(case.socket_total, snapshot.socket_buffer_exhausted_total);
        try std.testing.expectEqual(case.overload_total, snapshot.upstream_overload_total);
        try std.testing.expectEqual(case.other_total, snapshot.other_error_total);
    }
}

test "upstream.resolver: circuit opens on repeated failure and closes after half-open success" {
    const allocator = std.testing.allocator;

    var driver = FakeCircuitAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "circuit-unit",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
        .protocol_type = .udp,
        .timeout_ms = 50,
    };
    var resolver_live = true;
    defer if (resolver_live) resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x3701, "circuit.test", 1);
    defer allocator.free(packet);

    resolver.circuit_consecutive_failures.store(ti.upstream.resolver.resolver.CIRCUIT_FAILURE_THRESHOLD - 1, .release);
    try std.testing.expectError(error.FakeCircuitFailure, upstream_blocking.queryBlocking(&resolver, "circuit.test", 1, packet, "circuit-open", null));

    var snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqualStrings("open", @tagName(snapshot.circuit_state));
    try std.testing.expectEqual(@as(u64, 1), snapshot.circuit_open_total);
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);

    try std.testing.expectError(error.CircuitOpen, upstream_blocking.queryBlocking(&resolver, "circuit.test", 1, packet, "circuit-reject", null));
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
    try std.testing.expectEqual(@as(u64, 1), resolver.circuit_rejected_total.load(.acquire));
    snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(@as(u64, 1), snapshot.failures_total);

    resolver.circuit_open_until_ns.store(compat_time.monotonicNs() - 1, .release);
    driver.fail = false;
    var response = try upstream_blocking.queryBlocking(&resolver, "circuit.test", 1, packet, "circuit-half-open", null);
    defer response.deinit();

    snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqualStrings("closed", @tagName(snapshot.circuit_state));
    try std.testing.expectEqual(@as(u64, 1), snapshot.circuit_open_total);
    try std.testing.expectEqual(@as(u64, 1), resolver.circuit_half_open_probe_success_total.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), resolver.circuit_half_open_inflight.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), driver.submit_count);
    // Completion callbacks precede the owner's batched metric publication.
    resolver.deinit();
    resolver_live = false;
    try std.testing.expectEqual(@as(u64, 3), resolver.request_duration_count.load(.acquire));
}

test "upstream.resolver: invalid sync packet records immediate failure metrics" {
    const allocator = std.testing.allocator;

    var driver = FakeCircuitAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "invalid-sync",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
        .protocol_type = .udp,
        .timeout_ms = 50,
    };
    defer resolver.deinit();

    try std.testing.expectError(error.InvalidPacket, upstream_blocking.queryBlocking(&resolver, "invalid.test", 1, &[_]u8{0}, "invalid-sync", null));

    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(@as(u64, 1), snapshot.requests_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.request_duration_count);
    try std.testing.expectEqual(@as(u64, 0), snapshot.failures_total);
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "upstream.resolver: async cancel increments canceled counter without polluting failures" {
    const allocator = std.testing.allocator;

    var fake_driver = FakeMultiplexAsyncDriver{ .delay_ns = 60 * std.time.ns_per_s };
    var drivers = [_]async_driver_mod.AsyncDriver{fake_driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "mux-cancel-metrics",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 4,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    var deinitialized = false;
    defer if (!deinitialized) resolver.deinit();

    const packet = try buildDnsQuery(allocator, 0x3611, "mux-cancel.test", 1);
    defer allocator.free(packet);

    const WaitCancel = struct {
        done: std.Io.Event = .unset,
        canceled: bool = false,
        fn complete(ctx: *anyopaque, _: u64, value: upstreams.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = value;
            self.canceled = owned == .canceled;
            owned.deinit();
            self.done.set(std.testing.io);
        }
    };
    var wait = WaitCancel{};
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try resolver.submitRuntimeAsync(.{
        .name = "mux-cancel.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "muxcancl".*,
        .generation = 1,
        .completion_ctx = &wait,
        .completion_fn = WaitCancel.complete,
    });
    const submitted_deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    while (true) {
        fake_driver.mutex.lockUncancelable(std.Options.debug_io);
        const submitted = fake_driver.submit_count != 0;
        fake_driver.mutex.unlock(std.Options.debug_io);
        if (submitted) break;
        if (compat_time.monotonicNs() >= submitted_deadline) return error.Timeout;
        std.Thread.yield() catch {};
    }
    op.cancel();
    wait.done.waitUncancelable(std.testing.io);
    try std.testing.expect(wait.canceled);

    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(@as(u64, 1), snapshot.canceled_total);
    try std.testing.expectEqual(@as(u64, 0), snapshot.failures_total);
    try std.testing.expectEqual(@as(u64, 0), snapshot.timeout_total);
    resolver.deinit();
    deinitialized = true;
    try std.testing.expectEqual(@as(u64, 1), resolver.lane_queue_wait_count.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), resolver.lane_completion_latency_count.load(.acquire));
}

fn expectColdRuntime(resolver: *upstreams.ProtocolResolver) !void {
    try std.testing.expect(resolver.async_drivers == null);
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_lanes.len);
    try std.testing.expect(!resolver.runtime_ready.load(.acquire));
    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(.cold, snapshot.runtime_state);
    try std.testing.expectEqual(@as(usize, 0), snapshot.runtime_driver_count);
    try std.testing.expectEqual(@as(usize, 0), snapshot.runtime_lane_count);
    try std.testing.expectEqual(@as(u64, 0), snapshot.runtime_warm_total);
    try std.testing.expectEqual(@as(u64, 0), snapshot.runtime_pressure_count);
}

fn warmRuntime(resolver: *upstreams.ProtocolResolver) ![]client.async_driver.AsyncDriver {
    try expectColdRuntime(resolver);
    try resolver.ensureRuntime();
    const drivers = resolver.async_drivers.?;
    try std.testing.expect(drivers.len != 0);
    try std.testing.expectEqual(drivers.len, resolver.runtime_lanes.len);
    try std.testing.expect(resolver.runtime_ready.load(.acquire));
    try std.testing.expect(resolver.runtime_event_loop_threads.len != 0);
    try std.testing.expectEqual(resolver.runtime_event_loop_threads.len, resolver.runtime_controls.len);
    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(.warm, snapshot.runtime_state);
    try std.testing.expectEqual(drivers.len, snapshot.runtime_driver_count);
    try std.testing.expectEqual(drivers.len, snapshot.runtime_lane_count);
    try std.testing.expectEqual(@as(u64, 1), snapshot.runtime_generation);
    try std.testing.expectEqual(@as(u64, 1), snapshot.runtime_warm_total);
    try std.testing.expectEqual(@as(u64, 0), snapshot.runtime_pressure_count);
    try std.testing.expect(snapshot.runtime_last_used_ns != 0);
    return drivers;
}

test "upstream.resolver: runtime pressure records rejection without changing fixed capacity" {
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "pressure-unit",
        .allocator = std.testing.allocator,
        .protocol_type = .doh2,
        .configured_driver_count = 4,
        .query_limit = 1,
    };

    resolver.noteRuntimePressure();
    resolver.noteRuntimePressure();

    const snapshot = resolver.snapshotMetrics();
    try std.testing.expectEqual(.cold, snapshot.runtime_state);
    try std.testing.expectEqual(@as(usize, 0), snapshot.runtime_driver_count);
    try std.testing.expectEqual(@as(u64, 2), snapshot.runtime_pressure_count);
}

test "upstream.resolver: runtime snapshot distinguishes hot and draining" {
    const allocator = std.testing.allocator;

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "runtime-state",
        allocator,
        try upstream_plan.create("runtime-state", "tcp", "127.0.0.1", 5353, null, null, null, 1000, null),
    );
    defer resolver.deinit();

    _ = try warmRuntime(&resolver);
    _ = resolver.resolver_inflight_count.fetchAdd(1, .acq_rel);
    try std.testing.expectEqual(.hot, resolver.snapshotMetrics().runtime_state);
    _ = resolver.resolver_inflight_count.fetchSub(1, .acq_rel);

    _ = resolver.runtime_gate.close();
    try std.testing.expectEqual(.draining, resolver.snapshotMetrics().runtime_state);
    resolver.runtime_gate.reopen();
}

test "upstream.resolver: runtime snapshot holds lifecycle lock" {
    const Worker = struct {
        fn run(
            resolver: *upstreams.ProtocolResolver,
            started: *std.Io.Event,
            finished: *std.atomic.Value(bool),
        ) void {
            started.set(std.testing.io);
            _ = resolver.snapshotMetrics();
            finished.store(true, .release);
        }
    };

    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "snapshot-lifecycle-lock",
        .allocator = std.testing.allocator,
        .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
        .protocol_type = .udp,
    };
    var started: std.Io.Event = .unset;
    var finished = std.atomic.Value(bool).init(false);
    var worker: ?std.Thread = null;
    defer if (worker) |thread| thread.join();
    {
        resolver.runtime_lanes_init_mutex.lockUncancelable(std.Options.debug_io);
        defer resolver.runtime_lanes_init_mutex.unlock(std.Options.debug_io);
        worker = try std.Thread.spawn(.{}, Worker.run, .{ &resolver, &started, &finished });
        try started.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
        for (0..16) |_| std.Thread.yield() catch {};
        try std.testing.expect(!finished.load(.acquire));
    }
    worker.?.join();
    worker = null;
    try std.testing.expect(finished.load(.acquire));
}

test "upstream.resolver: startup runtime stays ready across inactivity" {
    const allocator = std.testing.allocator;

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "idle-release",
        allocator,
        try upstream_plan.create("idle-release", "tcp", "127.0.0.1", 5353, null, null, null, 1000, null),
    );
    defer resolver.deinit();

    _ = try warmRuntime(&resolver);
    try resolver.ensureRuntimeEventLoop();
    try std.testing.expect(resolver.runtime_event_loop_threads.len != 0);
    try std.testing.expectEqual(resolver.runtime_event_loop_threads.len, resolver.runtime_controls.len);
    for (resolver.runtime_lanes, 0..) |lane, index| {
        try std.testing.expect(lane.control.? == &resolver.runtime_controls[index % resolver.runtime_controls.len]);
        try std.testing.expectEqual(index / resolver.runtime_controls.len, lane.control_index);
    }

    const lanes = resolver.runtime_lanes.ptr;
    const threads = resolver.runtime_event_loop_threads.ptr;
    resolver.runtime_last_used_ns.store(1, .release);
    try resolver.ensureRuntime();
    try std.testing.expectEqual(lanes, resolver.runtime_lanes.ptr);
    try std.testing.expectEqual(threads, resolver.runtime_event_loop_threads.ptr);
    try std.testing.expectEqual(.warm, resolver.snapshotMetrics().runtime_state);
    try std.testing.expectEqual(@as(u64, 1), resolver.snapshotMetrics().runtime_warm_total);
}

test "upstream.resolver: tcp upstream uses owner lanes" {
    const allocator = std.testing.allocator;

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "tcp-pool",
        allocator,
        try upstream_plan.create("tcp-pool", "tcp", "127.0.0.1", 5353, null, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;

    try std.testing.expectEqual(resolver.configured_driver_count, drivers.len);
    try std.testing.expectEqual(runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY, target);
}

test "upstream.resolver: dot upstream uses owner lanes" {
    const allocator = std.testing.allocator;

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "dot-pool",
        allocator,
        try upstream_plan.create("dot-pool", "dot", "127.0.0.1", 853, .{}, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;

    try std.testing.expectEqual(resolver.configured_driver_count, drivers.len);
    try std.testing.expectEqual(runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY, target);
}

test "upstream.resolver: doh1 upstream uses runtime-derived stream pool" {
    const allocator = std.testing.allocator;
    const doh1_tls = config.types.TLSConfig{
        .min_version = "1.2",
        .alpn_protocols = &[_][]const u8{"http/1.1"},
    };

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "doh1-pool",
        allocator,
        try upstream_plan.create("doh1-pool", "doh", "127.0.0.1", 443, doh1_tls, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;
    const default_capacity = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY;

    try std.testing.expectEqual(.doh1, resolver.protocol_type);
    try std.testing.expectEqual(resolver.configured_driver_count, drivers.len);
    try std.testing.expectEqual(default_capacity, target);
    try std.testing.expectEqual(default_capacity, drivers.len);
}

test "upstream.resolver: doh3 upstream uses runtime-derived connection pool" {
    const allocator = std.testing.allocator;
    const doh3_tls = config.types.TLSConfig{
        .min_version = "1.3",
        .alpn_protocols = &[_][]const u8{"h3"},
    };

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "doh3-pool",
        allocator,
        try upstream_plan.create("doh3-pool", "doh", "127.0.0.1", 443, doh3_tls, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;

    try std.testing.expectEqual(@as(usize, 1), drivers.len);
    try std.testing.expect(target > drivers.len);
    try std.testing.expectEqual(@as(usize, 1), resolver.configured_driver_count);
}

test "upstream.resolver: doh2 upstream uses runtime-derived connection pool" {
    const allocator = std.testing.allocator;
    const doh2_tls = config.types.TLSConfig{
        .min_version = "1.2",
        .alpn_protocols = &[_][]const u8{"h2"},
    };

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "doh2-pool",
        allocator,
        try upstream_plan.create("doh2-pool", "doh", "127.0.0.1", 443, doh2_tls, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;

    try std.testing.expectEqual(@as(usize, 1), drivers.len);
    try std.testing.expect(target > drivers.len);
    try std.testing.expectEqual(@as(usize, 1), resolver.configured_driver_count);
}

test "upstream.resolver: doq upstream uses runtime-derived connection pool" {
    const allocator = std.testing.allocator;

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "doq-pool",
        allocator,
        try upstream_plan.create("doq-pool", "doq", "127.0.0.1", 853, null, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;

    try std.testing.expectEqual(@as(usize, 1), drivers.len);
    try std.testing.expect(target > drivers.len);
    try std.testing.expectEqual(@as(usize, 1), resolver.configured_driver_count);
}

test "upstream.resolver: udp upstream uses runtime datagram owner lanes" {
    const allocator = std.testing.allocator;

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "udp-pool",
        allocator,
        try upstream_plan.create("udp-pool", "udp", "127.0.0.1", 5353, null, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;

    try std.testing.expectEqual(@as(usize, 1), drivers.len);
    try std.testing.expect(target >= drivers.len);
    try std.testing.expectEqual(runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY, target);
}

test "upstream.resolver: doh2 upstream uses runtime-derived connection pool for doh alias" {
    const allocator = std.testing.allocator;
    const doh2_tls = config.types.TLSConfig{
        .alpn_protocols = &[_][]const u8{"h2"},
    };

    var resolver = try upstreams.ProtocolResolver.init(
        std.testing.io,
        "doh-pool",
        allocator,
        try upstream_plan.create("doh-pool", "doh", "127.0.0.1", 443, doh2_tls, null, null, 1000, null),
    );
    defer resolver.deinit();

    const drivers = try warmRuntime(&resolver);
    const target = resolver.query_limit;

    try std.testing.expectEqual(@as(usize, 1), drivers.len);
    try std.testing.expect(target > drivers.len);
    try std.testing.expectEqual(@as(usize, 1), resolver.configured_driver_count);
}

test "outbound.dns_client.tcp: reused connection failure is fail-fast" {
    const allocator = std.testing.allocator;

    var upstream_server: FailingTcpUpstreamServer = .{};
    try upstream_server.init(0);
    defer upstream_server.deinit();
    try std.testing.expectError(error.AlreadyRunning, upstream_server.init(0));

    var tcp_async = try tcp_client.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = upstream_server.port,
        .timeout_ms = 500,
    });
    defer tcp_async.asDriver().deinit();

    const driver = tcp_async.asDriver();

    const original = try buildDnsQuery(allocator, 0x1001, "fail-fast-one.test", 1);
    defer allocator.free(original);
    var edns = dns.edns.EdnsOptBuilder.init(allocator);
    defer edns.deinit();
    const padding = try allocator.alloc(u8, 8192);
    @memset(padding, 0);
    try edns.addOption(.PADDING, padding);
    const opt = try edns.build();
    defer opt.deinitOwned(allocator);
    const q1 = try dns.modifyEdns(original, &opt, allocator);
    defer allocator.free(q1);
    const q2 = try buildDnsQuery(allocator, 0x1002, "fail-fast-two.test", 1);
    defer allocator.free(q2);

    const resp1 = try async_query.query(driver, q1, allocator, 500, 1, "UNITTCP0".*);
    defer allocator.free(resp1);
    const hdr1 = try dns.parseHeader(resp1);
    try std.testing.expectEqual(@as(u16, 0x1001), hdr1.id);

    try std.testing.expectError(error.ConnectionClosed, async_query.query(driver, q2, allocator, 500, 2, "UNITTCP0".*));

    try std.testing.expectEqual(@as(usize, 1), upstream_server.accepted_connections.load(.seq_cst));
    try std.testing.expectEqual(@as(usize, 2), upstream_server.handled_queries.load(.seq_cst));
    upstream_server.deinit();
    try std.testing.expect(upstream_server.listen_fd == null);
    try std.testing.expect(upstream_server.thread == null);
}

test "outbound.dns_client.tcp: idle close is replaced before submit" {
    const allocator = std.testing.allocator;

    var upstream_server: FailingTcpUpstreamServer = .{ .close_after_first_response = true };
    try upstream_server.init(0);
    defer upstream_server.deinit();

    var tcp_async = try tcp_client.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = upstream_server.port,
        .timeout_ms = 500,
    });
    defer tcp_async.asDriver().deinit();

    const driver = tcp_async.asDriver();

    const q1 = try buildDnsQuery(allocator, 0x1101, "idle-close-one.test", 1);
    defer allocator.free(q1);
    const q2 = try buildDnsQuery(allocator, 0x1102, "idle-close-two.test", 1);
    defer allocator.free(q2);

    const resp1 = try async_query.query(driver, q1, allocator, 500, 1, "UNITTCP0".*);
    defer allocator.free(resp1);
    const hdr1 = try dns.parseHeader(resp1);
    try std.testing.expectEqual(@as(u16, 0x1101), hdr1.id);

    // Wait for the peer's close to become observable instead of assuming a
    // fixed sleep is enough; submit then must replace the idle connection.
    try waitForPeerClose(driver, 1000);

    const resp2 = try async_query.query(driver, q2, allocator, 500, 2, "UNITTCP0".*);
    defer allocator.free(resp2);
    const hdr2 = try dns.parseHeader(resp2);
    try std.testing.expectEqual(@as(u16, 0x1102), hdr2.id);

    try std.testing.expectEqual(@as(usize, 2), upstream_server.accepted_connections.load(.seq_cst));
    try std.testing.expectEqual(@as(usize, 2), upstream_server.handled_queries.load(.seq_cst));
}

fn waitGroupDrain(group: *upstreams.Group) void {
    while (group.lifetime.users() != 0) {
        wizdns.platform.compat.time.sleepNs(std.time.ns_per_ms);
    }
    group.async_mutex.lockUncancelable(std.testing.io);
    group.async_mutex.unlock(std.testing.io);
}

const GroupCleanupAllocator = struct {
    group: *upstreams.Group,
    freed_after_drain: std.atomic.Value(bool) = .init(false),

    fn allocator(self: *@This()) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }

    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        return std.testing.allocator.rawAlloc(len, alignment, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (self.group.lifetime.users() == 0) self.freed_after_drain.store(true, .release);
        std.testing.allocator.rawFree(memory, alignment, ret_addr);
    }
};

test "upstream.group: active lifetime includes async context cleanup" {
    const allocator = std.testing.allocator;
    for ([_]@FieldType(upstreams.Group, "strategy"){ .round_robin, .failover, .race }) |strategy_kind| {
        var first_driver = FakeMultiplexAsyncDriver{};
        var second_driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
        var first_drivers = [_]async_driver_mod.AsyncDriver{first_driver.asDriver()};
        var second_drivers = [_]async_driver_mod.AsyncDriver{second_driver.asDriver()};
        var first = upstreams.Server{
            .name = "lifetime-first",
            .allocator = allocator,
            .resolver = .{ .workers = 1, .name = "lifetime-first", .allocator = allocator, .async_drivers = &first_drivers, .owns_async_drivers = false, .query_limit = 8, .protocol_type = .doh2, .timeout_ms = 500 },
        };
        defer first.deinit();
        var second = upstreams.Server{
            .name = "lifetime-second",
            .allocator = allocator,
            .resolver = .{ .workers = 1, .name = "lifetime-second", .allocator = allocator, .async_drivers = &second_drivers, .owns_async_drivers = false, .query_limit = 8, .protocol_type = .doh2, .timeout_ms = 500 },
        };
        defer second.deinit();
        const members = [_]upstreams.Upstream{ .{ .server = &first }, .{ .server = &second } };
        var group = try upstreams.Group.init(std.testing.io, "lifetime", allocator, &members, strategy_kind);
        defer group.deinit();
        var cleanup = GroupCleanupAllocator{ .group = &group };
        group.allocator = cleanup.allocator();
        defer group.allocator = allocator;
        const packet = try buildDnsQuery(allocator, 0x1234, "lifetime.test", 1);
        defer allocator.free(packet);
        var ctx = ResolverDirectAsyncCtx{};
        upstream_blocking.prepare(&group) catch |err| switch (err) {
            error.Stopping, error.Interrupted => {},
            else => return err,
        };
        var op = try group.submitAsync(.{
            .name = "lifetime.test",
            .qtype = 1,
            .query_packet = packet,
            .request_id = @splat('L'),
            .generation = 1,
            .completion_ctx = &ctx,
            .completion_fn = ResolverDirectAsyncCtx.complete,
        });
        try waitResolverDirectAsync(&ctx, &op);
        defer ctx.body.deinit();
        waitGroupDrain(&group);
        try std.testing.expect(ctx.err == null);
        try std.testing.expect(!cleanup.freed_after_drain.load(.acquire));
    }
}

test "upstream.resolver: slot reuse isolates stale cancellation and retains the last publisher" {
    const Mailbox = @FieldType(resolver_internals.runtime_lane.RuntimeLane, "controls");
    const Publication = struct {
        resolver: *upstreams.ProtocolResolver,
        receiver: ?Mailbox.Receiver = null,
        fn publish(ctx: *anyopaque, _: upstreams.async_operation.AsyncOperation) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            // Publication runs under the lane lock, before the owner can consume this entry.
            self.receiver = self.resolver.runtime_lanes[0].entries_head.?.receiver.retain() catch unreachable;
            return false;
        }
    };
    const allocator = std.testing.allocator;
    var driver = FakeClaimedMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "stale-cancel",
        .allocator = allocator,
        .async_drivers = drivers[0..],
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();
    const packet = try buildDnsQuery(allocator, 0x2250, "stale-cancel.test", 1);
    defer allocator.free(packet);
    var previous: upstreams.async_operation.AsyncOperation = .{};
    var previous_ticket: ?Mailbox.Ticket = null;
    for (0..3) |cycle| {
        driver.allow_complete.store(false, .release);
        defer driver.allow_complete.store(true, .release);
        resolver.async_drivers = drivers[0..];
        var publication: Publication = .{ .resolver = &resolver };
        defer if (publication.receiver) |*receiver| receiver.deinit();
        var ctx = ResolverDirectAsyncCtx{};
        defer ctx.body.deinit();
        upstream_blocking.prepare(&resolver) catch |err| switch (err) {
            error.Stopping, error.Interrupted => {},
            else => return err,
        };
        var op = try resolver.submitRuntimeAsync(.{
            .name = "stale-cancel.test",
            .qtype = 1,
            .query_packet = packet,
            .request_id = "STALECAN".*,
            .generation = cycle + 1,
            .completion_ctx = &ctx,
            .completion_fn = ResolverDirectAsyncCtx.complete,
            .operation_sink = .{ .ctx = &publication, .publish = Publication.publish },
        });
        var stale_cancel = previous.cancelDataCopy();
        stale_cancel.cancel();
        {
            const lane = &resolver.runtime_lanes[0];
            lane.controls.mutex.lockUncancelable(std.Options.debug_io);
            defer lane.controls.mutex.unlock(std.Options.debug_io);
            try std.testing.expect(!lane.controls.canceledLocked(lane.entries_head.?.receiver.ticket));
        }
        try std.testing.expect(!ctx.done.isSet());
        driver.allow_complete.store(true, .release);
        try waitResolverDirectAsync(&ctx, &op);
        try std.testing.expect(ctx.err == null);
        try std.testing.expectEqual(cycle + 1, ctx.generation);
        const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
        while (resolver.runtime_gate.users() != 0 or resolver.runtime_lanes[0].inflight() != 0) {
            if (compat_time.monotonicNs() >= deadline_ns) return error.Timeout;
            std.Thread.yield() catch {};
        }
        const ticket = publication.receiver.?.ticket;
        if (previous_ticket) |old| try std.testing.expect(!std.meta.eql(old, ticket));
        previous_ticket = ticket;
        try std.testing.expect(!resolver.runtime_gate.isClosed());
        try std.testing.expectEqual(@as(usize, 1), resolver.runtime_controls.len);
        publication.receiver.?.deinit();
        publication.receiver = null;
        previous = op;
        stale_cancel = previous.cancelDataCopy();
        stale_cancel.cancel();
        try std.testing.expectEqual(@as(usize, 0), resolver.runtime_gate.users());
    }
}

test "upstream.resolver: bootstrap preserves query errors without another family attempt" {
    const allocator = std.testing.allocator;
    for ([_]u16{ 1, 28 }) |failed_qtype| {
        for ([_]anyerror{ error.Timeout, error.OutOfMemory, error.Interrupted, error.Canceled, error.ConnectionClosed }) |expected| {
            var handler = FakeBootstrapAsyncDriver{
                .allocator = allocator,
                .expect_name = "proxy.example.com",
                .query_error = expected,
                .error_qtype = failed_qtype,
            };
            var drivers = [_]async_driver_mod.AsyncDriver{handler.asDriver()};
            var resolver = upstreams.ProtocolResolver{
                .workers = 1,
                .name = "bootstrap",
                .allocator = allocator,
                .async_drivers = &drivers,
                .owns_async_drivers = false,
                .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
                .protocol_type = .udp,
            };
            defer resolver.deinit();

            try resolver.ensureRuntime();
            try std.testing.expectError(expected, resolver.proxyAddressResolver().resolve("proxy.example.com", 1080, allocator));
            try std.testing.expectEqual(@as(usize, if (failed_qtype == 1) 1 else 2), handler.query_count);
        }
    }
}

test "upstream.resolver: bootstrap reports unknown host after both empty answers" {
    const allocator = std.testing.allocator;
    var handler = FakeBootstrapAsyncDriver{
        .allocator = allocator,
        .expect_name = "proxy.example.com",
    };
    var drivers = [_]async_driver_mod.AsyncDriver{handler.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "bootstrap",
        .allocator = allocator,
        .async_drivers = &drivers,
        .owns_async_drivers = false,
        .query_limit = runtime_limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
        .protocol_type = .udp,
    };
    defer resolver.deinit();

    try resolver.ensureRuntime();
    try std.testing.expectError(error.UnknownHostName, resolver.proxyAddressResolver().resolve("proxy.example.com", 1080, allocator));
    try std.testing.expectEqual(@as(usize, 2), handler.query_count);
    try std.testing.expectEqualSlices(u16, &.{ 1, 28 }, &handler.queries);
}

test "upstream.resolver: runtime owner probes auxiliary read fd before expired driver deadline" {
    const allocator = std.testing.allocator;

    var wakeup = try compat_wakeup.WakeupSocket.init();
    defer wakeup.deinit();
    var primary = try compat_wakeup.WakeupSocket.init();
    defer primary.deinit();
    wakeup.trigger();
    try net.waitReadable(wakeup.recv_sock, 1000);

    var fake_driver = InternalReadyEventBeforeTimeoutDriver{ .poll_wakeup = &primary, .read_watch_fd = wakeup.recv_sock, .interest = .{} };
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 16);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();

    const packet = try buildDnsQuery(allocator, 0x2221, "mux-owner-ready-before-timeout.test", 1);
    defer allocator.free(packet);

    const token: internal_async_driver_mod.QueryToken = 2221;
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lane.tryReserve(8));
    try submitRuntimeLane(&lane, token, "MUXOWNR1".*, packet, compat_time.monotonicNs() -| 1, &sink);

    try std.testing.expect(lane.drainControlQueues(allocator));

    var out: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try resolver_internals.runtime_event_loop.driveExpiredLaneReadyAware(&lane, compat_time.monotonicNs(), allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), fake_driver.on_event_count);
    try std.testing.expectEqual(@as(usize, 0), fake_driver.on_timeout_count);
    try std.testing.expectEqual(@as(usize, 1), sink.seen);
    try std.testing.expectEqual(token, sink.token);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
}

test "upstream.resolver: releasing mixed driver responses uses each body owner" {
    const allocator = std.testing.allocator;
    var first = std.testing.FailingAllocator.init(allocator, .{});
    var second = std.testing.FailingAllocator.init(allocator, .{});
    var responses: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer responses.deinit(allocator);
    try responses.ensureTotalCapacity(allocator, 3);
    responses.appendAssumeCapacity(.{
        .token = 1,
        .body = internal_async_driver_mod.ResponseBody.allocatorOwned(first.allocator(), try first.allocator().dupe(u8, "first")),
    });
    responses.appendAssumeCapacity(.{
        .token = 2,
        .body = internal_async_driver_mod.ResponseBody.allocatorOwned(second.allocator(), try second.allocator().dupe(u8, "second")),
        .err = error.Canceled,
    });
    responses.appendAssumeCapacity(.{ .token = 3, .err = error.Timeout });
    resolver_internals.driver_pool.releaseResponses(&responses);
    try std.testing.expectEqual(@as(usize, 0), responses.items.len);
    try std.testing.expectEqual(@as(usize, 5), first.freed_bytes);
    try std.testing.expectEqual(@as(usize, 6), second.freed_bytes);
    resolver_internals.driver_pool.releaseResponses(&responses);
    try std.testing.expectEqual(@as(usize, 5), first.freed_bytes);
    try std.testing.expectEqual(@as(usize, 6), second.freed_bytes);
}

test "upstream.resolver: lane shutdown drains submit and cancel ownership without allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var sink = DirectCompletionSink{ .allocator = allocator };
    {
        var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
        try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 32);
        defer lane_fixture.deinit(&lane);
        var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
        defer controls.deinit();
        for (0..24) |i| {
            try std.testing.expect(lane.tryReserve(32));
            try submitRuntimeLane(&lane, @intCast(i + 1), "DRAINEND".*, &.{ 1, 2, 3 }, 1, &sink);
            if (i % 2 == 0) lane.cancel(@intCast(i + 1));
        }
        try std.testing.expectEqual(@as(usize, 24), lane.inflight());
        // Any allocation attempt during deinit would fail, including a resize.
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
    }
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 24), sink.dropped);
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
}

test "upstream.resolver: owner stop seals admission and drains queued cancellation" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, fake_driver.asDriver(), 8);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    var sink = DirectCompletionSink{ .allocator = allocator };
    for (0..4) |i| {
        try std.testing.expect(lane.tryReserve(8));
        try submitRuntimeLane(&lane, @intCast(i + 1), "OWNSTOP1".*, &.{ 1, 2 }, 1, &sink);
    }
    lane.cancel(1);
    lane.cancel(2);
    try std.testing.expectEqual(@as(usize, 4), lane.inflight());
    try std.testing.expect(lane.tryReserve(8)); // A submitter retained admission before stop.
    lane.stopOwned(error.Stopping);
    try std.testing.expectEqual(@as(usize, 2), sink.seen);
    try std.testing.expectEqual(@as(usize, 2), sink.dropped);
    try std.testing.expectEqual(@as(usize, 1), lane.inflight());
    try std.testing.expect(!lane.hasControlWork());
    try std.testing.expect(!RuntimeControls.isDrained(&lane));
    try std.testing.expect(!lane.tryReserve(8));
    try std.testing.expectError(error.Stopping, submitRuntimeLane(&lane, 5, "OWNSTOP2".*, &.{ 1, 2 }, 1, &sink));
    lane.releaseReservation(); // Failed publication keeps the reservation with its caller.
    try std.testing.expect(RuntimeControls.isDrained(&lane));
    lane.stopOwned(error.Stopping);
    lane.cancel(1);
    try std.testing.expectEqual(@as(usize, 2), sink.seen);
    try std.testing.expectEqual(@as(usize, 2), sink.dropped);
}

test "upstream.resolver: owner retires owned driver before join returns" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lanes: [1]resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lanes[0], allocator, fake_driver.asDriver(), 8);
    defer lane_fixture.deinit(&lanes[0]);
    var controls = try RuntimeControls.init(allocator, &lanes, 1);
    defer controls.deinit();
    var sink = DirectCompletionSink{ .allocator = allocator };
    try std.testing.expect(lanes[0].tryReserve(8));
    try submitRuntimeLane(&lanes[0], 1, "OWNFREE1".*, &.{ 1, 2 }, 1, &sink);
    var stop: std.atomic.Value(bool) = .init(true);
    const parent_thread = std.Thread.getCurrentId();
    const thread = try std.Thread.spawn(.{}, resolver_internals.runtime_event_loop.run, .{resolver_internals.runtime_event_loop.Shard{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .owns_drivers = true,
    }});
    thread.join();
    try std.testing.expectEqual(@as(usize, 1), fake_driver.deinit_count);
    try std.testing.expect(fake_driver.deinit_thread.? != parent_thread);
    try std.testing.expect(lanes[0].driver_retired);
    try std.testing.expect(RuntimeControls.isDrained(&lanes[0]));
    try std.testing.expectEqual(@as(usize, 1), sink.seen);
    try std.testing.expect(!lanes[0].capacitySnapshot().connection_active);
}

test "upstream.resolver: canceled startup never transfers driver ownership" {
    const allocator = std.testing.allocator;
    var fake_driver = InternalFakeMultiplexAsyncDriver{};
    var lanes: [1]resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lanes[0], allocator, fake_driver.asDriver(), 8);
    defer lane_fixture.deinit(&lanes[0]);
    var stop: std.atomic.Value(bool) = .init(true);
    var startup: resolver_internals.runtime_event_loop.Startup = .{};
    startup.mutex.lockUncancelable(std.Options.debug_io);
    const thread = std.Thread.spawn(.{}, resolver_internals.runtime_event_loop.run, .{resolver_internals.runtime_event_loop.Shard{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .owns_drivers = true,
        .startup = &startup,
    }}) catch |err| {
        startup.mutex.unlock(std.Options.debug_io);
        return err;
    };
    startup.mutex.unlock(std.Options.debug_io);
    thread.join();
    try std.testing.expectEqual(@as(usize, 0), fake_driver.deinit_count);
    try std.testing.expect(!lanes[0].driver_retired);
    try std.testing.expect(lanes[0].tryReserve(8));
    lanes[0].releaseReservation();
    fake_driver.asDriver().deinit();
    try std.testing.expectEqual(@as(usize, 1), fake_driver.deinit_count);
}

test "upstream.resolver: publishing call retains runtime through publication and owner cancellation completion" {
    const Probe = struct {
        resolver: *upstreams.ProtocolResolver,
        publish_users: usize = 0,
        completion_users: usize = 0,
        completions: std.atomic.Value(usize) = .init(0),
        fn publish(ctx: *anyopaque, _: upstreams.async_operation.AsyncOperation) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.publish_users = self.resolver.runtime_gate.users();
            return true;
        }
        fn complete(ctx: *anyopaque, _: u64, response: upstreams.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.completion_users = self.resolver.runtime_gate.users();
            defer _ = self.completions.fetchAdd(1, .release);
            var owned = response;
            owned.deinit();
        }
    };
    const allocator = std.testing.allocator;
    var driver = FakeMultiplexAsyncDriver{ .delay_ns = std.time.ns_per_s };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "publisher-lifetime",
        .allocator = allocator,
        .async_drivers = &drivers,
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    defer resolver.deinit();
    const packet = try buildDnsQuery(allocator, 0x2260, "publisher.test", 1);
    defer allocator.free(packet);
    var probe: Probe = .{ .resolver = &resolver };
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var operation = try resolver.submitRuntimeAsync(.{
        .name = "publisher.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "PUBHOLD1".*,
        .generation = 1,
        .completion_ctx = &probe,
        .completion_fn = Probe.complete,
        .operation_sink = .{ .ctx = &probe, .publish = Probe.publish },
    });
    operation.cancel();
    try std.testing.expect(probe.publish_users >= 2);
    const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    while (resolver.runtime_gate.users() != 0 or probe.completions.load(.acquire) == 0) {
        if (compat_time.monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(probe.completion_users >= 1);
    try std.testing.expectEqual(@as(usize, 1), probe.completions.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_gate.users());
}

test "upstream.resolver: inline completion context retains runtime through the final callback" {
    const Probe = struct {
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        fn complete(ctx: *anyopaque, _: u64, response: upstreams.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = response;
            owned.deinit();
            self.entered.set(std.testing.io);
            self.release.waitUncancelable(std.testing.io);
        }
    };
    const allocator = std.testing.allocator;
    var driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "inline-completion",
        .allocator = allocator,
        .async_drivers = &drivers,
        .query_limit = 8,
        .protocol_type = .doh2,
    };
    defer resolver.deinit();
    var probe: Probe = .{};
    defer probe.release.set(std.testing.io);
    const packet = try buildDnsQuery(allocator, 0x2261, "cleanup.test", 1);
    defer allocator.free(packet);
    try resolver.ensureRuntime();
    _ = try resolver.submitRuntimeAsync(.{
        .name = "cleanup.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "CTXHOLD1".*,
        .generation = 1,
        .completion_ctx = &probe,
        .completion_fn = Probe.complete,
    });
    try probe.entered.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
    try std.testing.expectEqual(@as(usize, 1), resolver.runtime_gate.users());
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_lanes[0].inflight());
    try std.testing.expectEqual(0, resolver.resolver_inflight_count.load(.acquire));
    probe.release.set(std.testing.io);
    const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    while (resolver.runtime_gate.users() != 0 or resolver.runtime_lanes[0].inflight() != 0) {
        if (compat_time.monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch {};
    }
}

test "upstream.resolver: shutdown waits for retained publisher and rejects reinitialization" {
    const Shutdown = struct {
        resolver: *upstreams.ProtocolResolver,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.resolver.deinit();
            self.done.store(true, .release);
        }
    };
    const allocator = std.testing.allocator;
    var driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "shutdown-publisher",
        .allocator = allocator,
        .async_drivers = &drivers,
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    try resolver.ensureRuntime();
    var shutdown: Shutdown = .{ .resolver = &resolver };
    try std.testing.expect(try resolver.runtime_gate.acquire());
    const thread = std.Thread.spawn(.{}, Shutdown.run, .{&shutdown}) catch |err| {
        resolver.runtime_gate.release();
        resolver.deinit();
        return err;
    };
    {
        defer {
            resolver.runtime_gate.release();
            thread.join();
        }
        const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
        while (!resolver.runtime_gate.isClosed()) {
            if (compat_time.monotonicNs() >= deadline) return error.Timeout;
            std.Thread.yield() catch {};
        }
        try std.testing.expect(resolver.runtime_shutdown.load(.acquire));
        try std.testing.expect(!shutdown.done.load(.acquire));
        try std.testing.expectEqual(@as(usize, 1), resolver.runtime_gate.users());
        try std.testing.expectError(error.Stopping, resolver.ensureRuntime());
        try std.testing.expectError(error.Stopping, resolver.ensureRuntimeEventLoop());
        // Deriving a terminal reference must still work without reopening admission.
        try resolver.runtime_gate.retain();
        resolver.runtime_gate.release();
        try std.testing.expect(!shutdown.done.load(.acquire));
    }
    try std.testing.expect(shutdown.done.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_lanes.len);
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_gate.users());
    try std.testing.expect(resolver.runtime_gate.isClosed());
}

test "upstream.resolver: shutdown joins owner after completion callback exits" {
    const Completion = struct {
        entered: std.Io.Event = .unset,
        leave: std.Io.Event = .unset,
        calls: std.atomic.Value(usize) = .init(0),
        fn complete(ctx: *anyopaque, _: u64, response: upstreams.async_operation.UpstreamCompletion) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = response;
            owned.deinit();
            _ = self.calls.fetchAdd(1, .monotonic);
            self.entered.set(std.testing.io);
            self.leave.waitUncancelable(std.testing.io);
        }
    };
    const Shutdown = struct {
        resolver: *upstreams.ProtocolResolver,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.resolver.deinit();
            self.done.store(true, .release);
        }
    };
    const allocator = std.testing.allocator;
    var driver = FakeMultiplexAsyncDriver{};
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var resolver = upstreams.ProtocolResolver{
        .workers = 1,
        .name = "shutdown-completion",
        .allocator = allocator,
        .async_drivers = &drivers,
        .owns_async_drivers = false,
        .query_limit = 8,
        .protocol_type = .doh2,
        .timeout_ms = 500,
    };
    var completion: Completion = .{};
    var shutdown_thread: ?std.Thread = null;
    var deinitialized = false;
    defer {
        completion.leave.set(std.testing.io);
        if (shutdown_thread) |thread| thread.join() else if (!deinitialized) resolver.deinit();
    }
    const packet = try buildDnsQuery(allocator, 0x2262, "shutdown.test", 1);
    defer allocator.free(packet);
    upstream_blocking.prepare(&resolver) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    _ = try resolver.submitRuntimeAsync(.{
        .name = "shutdown.test",
        .qtype = 1,
        .query_packet = packet,
        .request_id = "SHUTDOWN".*,
        .generation = 1,
        .completion_ctx = &completion,
        .completion_fn = Completion.complete,
    });
    try completion.entered.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
    var shutdown: Shutdown = .{ .resolver = &resolver };
    shutdown_thread = try std.Thread.spawn(.{}, Shutdown.run, .{&shutdown});
    const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    while (!resolver.runtime_gate.isClosed()) {
        if (compat_time.monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(!shutdown.done.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), resolver.runtime_gate.users());
    try std.testing.expectError(error.Stopping, resolver.ensureRuntimeEventLoop());
    completion.leave.set(std.testing.io);
    shutdown_thread.?.join();
    shutdown_thread = null;
    deinitialized = true;
    try std.testing.expect(shutdown.done.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), completion.calls.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_gate.users());
    try std.testing.expectEqual(@as(usize, 0), resolver.runtime_lanes.len);
    try std.testing.expectError(error.Stopping, resolver.ensureRuntimeEventLoop());
}

test "upstream.resolver: cancellation sink retires on owner outside control lock" {
    const Sink = struct {
        lane: *resolver_internals.runtime_lane.RuntimeLane,
        dropped: usize = 0,
        thread_id: ?std.Thread.Id = null,
        inflight_at_drop: usize = 0,
        fn complete(_: *anyopaque, response: internal_async_driver_mod.QueryResponse) void {
            var owned = response;
            owned.body.deinit();
        }
        fn drop(ctx: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.dropped += 1;
            self.thread_id = std.Thread.getCurrentId();
            self.inflight_at_drop = self.lane.inflight();
            // Reentrant cancellation must not deadlock or duplicate the terminal.
            self.lane.cancel(1);
        }
    };
    const allocator = std.testing.allocator;
    var driver = InternalFakeMultiplexAsyncDriver{};
    var lanes: [1]resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lanes[0], allocator, driver.asDriver(), 1);
    defer lane_fixture.deinit(&lanes[0]);
    var controls = try RuntimeControls.init(allocator, &lanes, 1);
    defer controls.deinit();
    var sink: Sink = .{ .lane = &lanes[0] };
    try std.testing.expect(lanes[0].tryReserve(1));
    _ = try lanes[0].submit(.{
        .token = 1,
        .request_id = "CANCELTH".*,
        .dns_query = &.{ 1, 2 },
        .deadline_ns = 1,
    }, .{ .ctx = &sink, .complete = Sink.complete, .drop = Sink.drop }, null);
    lanes[0].cancel(1);
    lanes[0].cancel(1);
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    var stop: std.atomic.Value(bool) = .init(true);
    var startup: resolver_internals.runtime_event_loop.Startup = .{ .committed = true };
    const owner = try std.Thread.spawn(.{}, resolver_internals.runtime_event_loop.run, .{resolver_internals.runtime_event_loop.Shard{
        .allocator = allocator,
        .lanes = &lanes,
        .stop = &stop,
        .shard_index = 0,
        .shard_count = 1,
        .startup = &startup,
    }});
    owner.join();
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
    try std.testing.expect(sink.thread_id.? != std.Thread.getCurrentId());
    try std.testing.expectEqual(@as(usize, 0), sink.inflight_at_drop);
    try std.testing.expect(RuntimeControls.isDrained(&lanes[0]));
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "upstream.resolver: every terminal returns storage before delivery and keeps stopped admission closed" {
    const Sink = struct {
        lane: *resolver_internals.runtime_lane.RuntimeLane,
        calls: usize = 0,
        inflight_at_delivery: usize = 0,
        live_ticket: usize = 0,
        receivers_at_delivery: usize = 0,
        reusable: bool = false,
        fn observe(self: *@This()) void {
            self.calls += 1;
            self.inflight_at_delivery = self.lane.inflight();
            self.live_ticket = self.lane.controls.state().live;
            self.receivers_at_delivery = self.lane.controls.publishers.users();
            self.reusable = self.lane.tryReserve(1);
            if (self.reusable) self.lane.releaseReservation();
        }
        fn complete(ctx: *anyopaque, response: internal_async_driver_mod.QueryResponse) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var owned = response;
            defer owned.body.deinit();
            self.observe();
        }
        fn drop(ctx: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.observe();
        }
    };
    const Mode = enum { success, failure, cancel, deinit };
    const allocator = std.testing.allocator;
    const packet = try buildDnsQuery(allocator, 0x2280, "terminal-capacity.test", 1);
    defer allocator.free(packet);
    inline for (std.meta.tags(Mode)) |mode| {
        var driver = InternalFakeMultiplexAsyncDriver{};
        var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
        try lane_fixture.init(&lane, allocator, driver.asDriver(), 1);
        var destroyed = false;
        defer if (!destroyed) lane_fixture.deinit(&lane);
        var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
        defer controls.deinit();
        var sink: Sink = .{ .lane = &lane };
        try std.testing.expect(lane.tryReserve(1));
        _ = try lane.submit(.{
            .token = 1,
            .request_id = "TERMCAP1".*,
            .dns_query = packet,
            .deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s,
        }, .{ .ctx = &sink, .complete = Sink.complete, .drop = Sink.drop }, null);

        switch (mode) {
            .success => {
                _ = lane.drainControlQueues(allocator);
                var output: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
                defer output.deinit(allocator);
                try lane.driveOwned(compat_time.monotonicNs(), .{}, allocator, &output);
            },
            .failure => lane.failActive(error.ConnectionClosed),
            .cancel => {
                lane.cancel(1);
                _ = lane.drainControlQueues(allocator);
            },
            .deinit => {
                lane_fixture.deinit(&lane);
                destroyed = true;
            },
        }
        try std.testing.expectEqual(@as(usize, 1), sink.calls);
        try std.testing.expectEqual(@as(usize, 0), sink.inflight_at_delivery);
        try std.testing.expectEqual(@as(usize, 0), sink.live_ticket);
        try std.testing.expectEqual(@as(usize, 0), sink.receivers_at_delivery);
        try std.testing.expectEqual(mode != .deinit, sink.reusable);
        try std.testing.expectEqual(@as(usize, 0), lane.inflight());
        if (mode != .deinit) {
            try std.testing.expect(lane.tryReserve(1));
            lane.releaseReservation();
        }
    }
}

test "upstream.resolver: failed buffer retirement removes queued tokens without replay" {
    const allocator = std.testing.allocator;
    var driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.asDriver(), 64);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    var failed = DirectCompletionSink{ .allocator = allocator };
    for (0..36) |i| {
        try std.testing.expect(lane.tryReserve(64));
        try submitRuntimeLane(&lane, @intCast(i + 1), "OLDTOKEN".*, &.{ 1, 2 }, 1, &failed);
    }
    lane.failActive(error.ConnectionClosed);
    try std.testing.expectEqual(@as(usize, 36), failed.seen);
    try std.testing.expectEqual(@as(usize, 0), lane.inflight());
    // Retired tokens cannot consume the next admission cycle's control capacity.
    try std.testing.expectEqual(@as(usize, 0), lane.controls.state().pending);
    var fresh = DirectCompletionSink{ .allocator = allocator };
    const packet = try buildDnsQuery(allocator, 0x2290, "token.test", 1);
    defer allocator.free(packet);
    try std.testing.expect(lane.tryReserve(64));
    try submitRuntimeLane(&lane, 100, "NEWTOKEN".*, packet, compat_time.monotonicNs() + std.time.ns_per_s, &fresh);

    try std.testing.expect(lane.drainControlQueues(allocator));
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
    try std.testing.expectEqual(@as(u64, 100), driver.pending[0].?.token);
    try std.testing.expectEqualSlices(u8, packet, driver.pending[0].?.query);
    var output: std.ArrayList(internal_async_driver_mod.QueryResponse) = .empty;
    defer output.deinit(allocator);
    try lane.driveOwned(compat_time.monotonicNs(), .{}, allocator, &output);
    try std.testing.expectEqual(@as(usize, 1), fresh.seen);
    try std.testing.expectEqual(@as(u64, 100), fresh.token);
    try std.testing.expect(fresh.body_len > 0);
    try std.testing.expect(RuntimeControls.isDrained(&lane));
}

test "upstream.resolver: mixed control batches retain stable entries without allocating scratch" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.asDriver(), 2);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    var sink = DirectCompletionSink{ .allocator = allocator };
    for (1..3) |token| {
        try std.testing.expect(lane.tryReserve(2));
        try submitRuntimeLane(&lane, @intCast(token), "MIXEDCTL".*, "query", std.math.maxInt(u64), &sink);
    }
    lane.cancel(1);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    // The driver's copied protocol input is distinct from the lane's control storage.
    try std.testing.expect(lane.drainControlQueues(std.testing.allocator));
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
    try std.testing.expectEqual(@as(u64, 2), driver.pending[0].?.token);
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
    try std.testing.expectEqual(@as(usize, 1), lane.inflight());
    try std.testing.expectEqual(@as(usize, 0), lane.controls.state().pending);
    lane.cancel(2);
    try std.testing.expect(lane.drainControlQueues(std.testing.allocator));
    try std.testing.expectEqual(@as(usize, 2), sink.dropped);
    try std.testing.expectEqual(@as(usize, 0), sink.seen);
    try std.testing.expect(driver.pending[0] == null);
    try std.testing.expect(RuntimeControls.isDrained(&lane));
    try std.testing.expect(!failing.has_induced_failure);
}

test "upstream.resolver: unified control capacity reserves every cancellation before owner dispatch" {
    const allocator = std.testing.allocator;
    var driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.asDriver(), 2);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    var sink = DirectCompletionSink{ .allocator = allocator };

    const capacity = lane.operationCapacity();
    for (0..3) |round| {
        for (0..capacity) |index| {
            const token: u64 = @intCast(round * capacity + index + 1);
            try std.testing.expect(lane.tryReserve(capacity));
            try submitRuntimeLane(&lane, token, "CTRLALL1".*, "query", std.math.maxInt(u64), &sink);
        }
        for (0..capacity) |index| {
            const token: u64 = @intCast(round * capacity + index + 1);
            lane.cancel(token);
            lane.cancel(token);
        }
        try std.testing.expectEqual(lane.controls.queueStats().max_len, lane.controls.state().pending);
        try std.testing.expect(!lane.tryReserve(capacity));
        try std.testing.expectEqual(capacity, lane.inflight());
        try std.testing.expect(!lane.drainControlQueues(allocator));
        try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
        try std.testing.expectEqual(@as(usize, 0), lane.controls.state().pending);
        try std.testing.expectEqual((round + 1) * capacity, sink.dropped);
        try std.testing.expect(RuntimeControls.isDrained(&lane));
    }
}

test "upstream.resolver: failure consumes queued cancellations and releases all mailbox capacity" {
    const allocator = std.testing.allocator;
    var driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.asDriver(), 2);
    defer lane_fixture.deinit(&lane);
    var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
    defer controls.deinit();
    var sink = DirectCompletionSink{ .allocator = allocator };
    const capacity = lane.operationCapacity();
    try std.testing.expect(lane.tryReserve(capacity));
    try submitRuntimeLane(&lane, 1, "FAILCTRL".*, "query", std.math.maxInt(u64), &sink);
    lane.cancel(1);
    for (0..4) |round| {
        for (0..capacity - 1) |index| {
            const token: u64 = @intCast(2 + round * capacity + index);
            try std.testing.expect(lane.tryReserve(capacity));
            try submitRuntimeLane(&lane, token, "FAILCTRL".*, "query", std.math.maxInt(u64), &sink);
        }
        lane.failActive(error.ConnectionClosed);
        try std.testing.expectEqual(@as(usize, 0), lane.controls.state().pending);
        try std.testing.expectEqual(@as(usize, 0), lane.inflight());
        try std.testing.expectEqual(@as(usize, 1), sink.dropped);
        try std.testing.expectEqual((round + 1) * (capacity - 1), sink.seen);
    }
    lane.stopOwned(error.Stopping);
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
    try std.testing.expect(RuntimeControls.isDrained(&lane));
}

fn initializeRuntimeLaneMailbox(allocator: std.mem.Allocator) !void {
    var driver = InternalFakeMultiplexAsyncDriver{};
    var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.asDriver(), 3);
    defer lane_fixture.deinit(&lane);
    try std.testing.expect(RuntimeControls.isDrained(&lane));
    try std.testing.expectEqual(@as(usize, 6), lane.operationCapacity());
    try std.testing.expectEqual(@as(usize, 12), lane.controls.queueStats().max_len);
}

test "upstream.resolver: mailbox initialization rolls back every allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initializeRuntimeLaneMailbox, .{});
}

test "upstream.resolver: bounded canceled backlog preserves reservations across turns and failure cleanup" {
    inline for (.{ false, true }) |stop_early| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const allocator = failing.allocator();
        var driver = InternalFakeMultiplexAsyncDriver{};
        var lane: resolver_internals.runtime_lane.RuntimeLane = undefined;
        try lane_fixture.init(&lane, allocator, driver.asDriver(), 64);
        defer lane_fixture.deinit(&lane);
        var controls = try RuntimeControls.init(allocator, (&lane)[0..1], 1);
        defer controls.deinit();
        var sink = DirectCompletionSink{ .allocator = allocator };
        for (1..101) |token| {
            try std.testing.expect(lane.tryReserve(128));
            try submitRuntimeLane(&lane, @intCast(token), "BOUNDED1".*, "query", std.math.maxInt(u64), &sink);
        }
        for (1..101) |token| lane.cancel(@intCast(token));

        // Keep one publisher alive even after the owner finishes every sink.
        var publisher = try lane.storage.entries.get(1).?.receiver.retain();
        defer publisher.deinit();
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        try std.testing.expect(!lane.drainControlQueues(allocator));
        try std.testing.expectEqual(@as(usize, 136), lane.controls.state().pending);
        try std.testing.expectEqual(@as(usize, 100), lane.inflight());
        try std.testing.expectEqual(@as(usize, 0), sink.dropped);
        if (stop_early) {
            lane.stopOwned(error.Stopping);
        } else {
            while (lane.hasControlWork()) {
                const before = lane.controls.state().pending;
                try std.testing.expect(!lane.drainControlQueues(allocator));
                try std.testing.expectEqual(before - @min(before, 64), lane.controls.state().pending);
                try std.testing.expectEqual(100 - sink.dropped, lane.controls.state().live);
            }
        }
        try std.testing.expectEqual(@as(usize, 100), sink.dropped);
        try std.testing.expectEqual(@as(usize, 0), sink.seen);
        try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
        try std.testing.expectEqual(@as(usize, 0), lane.inflight());
        try std.testing.expect(!RuntimeControls.isDrained(&lane));
        publisher.deinit();
        try std.testing.expect(RuntimeControls.isDrained(&lane));
        try std.testing.expect(!failing.has_induced_failure);
    }
}
