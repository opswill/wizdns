// Drive the production outbound client and account for partial runs without counting unfinished queries.
const std = @import("std");
const runtime = @import("../cases/support/dns_client_runtime.zig");
const query = @import("../support/dns/async_query.zig");
const plan = @import("plan.zig");
const quic = @import("wizdns").platform.bindings.quic;
const proxy = @import("proxy.zig");
const Driver = runtime.client_mod.async_driver.AsyncDriver;
const a = std.heap.c_allocator;

fn connect(protocol: plan.Protocol, port: u16) !Driver {
    return runtime.client_factory.createAsyncDriver(std.testing.io, a, .{
        .protocol = protocol,
        .request_capacity = 128,
        .address = "127.0.0.1",
        .port = port,
        .tls_config = .{ .insecure_skip_verify = true },
        .timeout_ms = 5000,
    });
}

pub fn probe(protocol: plan.Protocol, port: u16, request: proxy.Request) !void {
    var driver = try connect(protocol, port);
    defer driver.deinit();
    const response = try query.query(driver, request.packet, a, 5000, 1, "BENCH001".*);
    defer a.free(response);
    if (try request.rejected(response, false)) return error.ProbeRejected;
}

pub const Round = struct {
    peers: [4]Worker = undefined,
    threads: [4]std.Thread = undefined,
    count: usize = 0,
    started: usize = 0,
    ready: std.Io.Event = .unset,
    start: std.Io.Event = .unset,
    done: std.Io.Event = .unset,
    ready_count: std.atomic.Value(usize) = .init(0),
    done_count: std.atomic.Value(usize) = .init(0),
    enabled: bool = false,

    pub fn prepare(self: *Round, case: plan.Scenario, port: u16, traffic: proxy.Traffic, latencies: []u64, rejections: []bool) ![]Worker {
        const queries = case.queries_per_client;
        const peers = self.peers[0..case.clients];
        for (peers, 0..) |*peer, i| {
            const transport = if (case.profile == .mixed_http) ([_]plan.Protocol{ .doh1, .doh2, .doh3 })[i] else case.protocol;
            peer.* = .{
                .driver = try connect(transport, port),
                .protocol = transport,
                .port = port,
                .scenario = case,
                .traffic = traffic,
                .latencies = latencies[i * queries ..][0..queries],
                .rejections = rejections[i * queries ..][0..queries],
                .round = self,
            };
            self.count += 1;
        }
        // Do not saturate shared budgets during preloading.
        if (case.suite == .pressure) for (peers) |*peer| peer.warmup();
        for (peers, self.threads[0..self.count]) |*peer, *thread| {
            thread.* = try std.Thread.spawn(.{}, Worker.run, .{peer});
            self.started += 1;
        }
        self.ready.waitUncancelable(std.testing.io);
        return peers;
    }

    fn join(self: *Round) void {
        for (self.threads[0..self.started]) |thread| thread.join();
        self.started = 0;
    }

    pub fn deinit(self: *Round) void {
        if (self.started != 0) {
            self.start.set(std.testing.io);
            self.join();
        }
        for (self.peers[0..self.count]) |*peer| peer.driver.deinit();
        self.count = 0;
    }

    fn waitForStart(self: *Round) bool {
        if (self.ready_count.fetchAdd(1, .acq_rel) + 1 == self.count) self.ready.set(std.testing.io);
        self.start.waitUncancelable(std.testing.io);
        return self.enabled;
    }

    pub fn measure(self: *Round) !struct { elapsed: u64, cpu_ns: u128 } {
        const cpu = @import("wizdns").platform.compat.process;
        const io = std.testing.io;
        var warmed = true;
        for (self.peers[0..self.count]) |*peer| warmed = warmed and peer.failure == null;
        const before = try cpu.readProcessCpu(io);
        // Cleanup also signals start, without authorizing timed requests.
        self.enabled = warmed;
        const begin = runtime.time.monotonicNs();
        self.start.set(io);
        self.done.waitUncancelable(io);
        const elapsed = runtime.time.monotonicNs() - begin;
        const after = try cpu.readProcessCpu(io);
        self.join();
        return .{ .elapsed = elapsed, .cpu_ns = after.totalNs() -| before.totalNs() };
    }
};

pub const Worker = struct {
    driver: Driver,
    protocol: plan.Protocol,
    port: u16,
    scenario: plan.Scenario,
    traffic: proxy.Traffic,
    submitted_count: usize = 0,
    completed_count: usize = 0,
    http_errors: usize = 0,
    servfail: usize = 0,
    latencies: []u64,
    rejections: []bool,
    round: *Round,
    failure: ?anyerror = null,

    // Closing a UDP socket alone leaves the listener's connection credit occupied.
    pub fn closeForRecovery(self: *Worker) !void {
        switch (self.protocol) {
            .doq => {
                const driver: *runtime.client_mod.doq_driver.DoqAsyncDriver = @ptrCast(@alignCast(self.driver.ptr));
                if (driver.client.conn) |conn| try sendClose(conn.socket, conn.conn.?);
            },
            .doh3 => {
                const driver: *runtime.client_mod.doh3_driver.Doh3AsyncDriver = @ptrCast(@alignCast(self.driver.ptr));
                if (driver.client.conn) |conn| try sendClose(conn.socket, conn.ngtcp2_conn.?);
            },
            else => {},
        }
    }

    fn sendClose(socket: runtime.socket.socket_t, conn: *quic.Connection) !void {
        var packet: [quic.MAX_PKTLEN_IPV4]u8 = undefined;
        var reason: quic.c.ngtcp2_ccerr = undefined;
        quic.c.ngtcp2_ccerr_default(&reason);
        const n = quic.c.ngtcp2_conn_write_connection_close(conn, null, null, &packet, packet.len, &reason, quic.timestamp());
        if (n <= 0) return error.WriteCloseFailed;
        const bytes = packet[0..@intCast(n)];
        if (try runtime.net.sendmsgConnected(socket, bytes, 0) != bytes.len) return error.ShortWrite;
    }

    fn resumeQueries(self: *Worker, driver: anytype) !void {
        const ssl = @import("wizdns").platform.bindings.ssl;
        var previous: ?*ssl.SSL_SESSION = null;
        defer if (previous) |ticket| ssl.SSL_SESSION_free(ticket);
        for (self.latencies, self.rejections, 0..) |*latency, *rejection, i| {
            const session = try @import("../support/dns/quic_ticket.zig").acquire(driver, previous, a);
            if (previous) |old| ssl.SSL_SESSION_free(old);
            previous = session;
            const deadline = driver.client.quiescentCloseDeadlineNs() orelse return error.ConnectionNotIdle;
            if (!driver.client.closeIdleConnectionIfQuiescent(deadline)) return error.ConnectionNotIdle;
            const begin = runtime.time.monotonicNs();
            self.submitted_count += 1;
            const response = try query.query(self.driver, self.traffic.timed[0].packet, a, 5000, i + plan.warmup + 1, "RESUME01".*);
            defer a.free(response);
            if (try self.traffic.timed[0].rejected(response, false)) return error.ProbeRejected;
            const connection = driver.client.conn orelse return error.ConnectionClosed;
            if (ssl.SSL_session_reused(connection.ssl) != 1) return error.SessionNotResumed;
            latency.* = runtime.time.monotonicNs() - begin;
            rejection.* = false;
            self.completed_count += 1;
        }
    }

    // After the last response the normal caller would keep polling the driver.
    // Deliver delayed ACKs without submitting a probe or extending the QPS window.
    pub fn finishTransport(self: *Worker, deadline: u64) !void {
        var out: std.ArrayList(runtime.client_mod.async_driver.QueryResponse) = .empty;
        defer {
            for (out.items) |*response| response.body.deinit();
            out.deinit(a);
        }
        const ready = query.waitReady(self.driver, deadline, null) catch |err| switch (err) {
            error.Timeout => return,
            else => return err,
        };
        const now = runtime.time.monotonicNs();
        if (!ready.hasAny() and (self.driver.nextDeadlineNs() orelse std.math.maxInt(u64)) <= now)
            try self.driver.onTimeout(now, a, &out)
        else
            try self.driver.onEvent(now, ready, a, &out);
        if (out.items.len != 0) return error.UnexpectedCompletion;
    }

    fn warmup(self: *@This()) void {
        self.requests(false) catch |err| {
            self.failure = err;
        };
    }

    fn requests(self: *@This(), measured: bool) !void {
        const sequence = if (measured) self.traffic.timed else self.traffic.warm;
        const total = if (measured) self.latencies.len else plan.warmup;
        if (measured and self.scenario.profile == .resumed) {
            switch (self.protocol) {
                .doq => try self.resumeQueries(@as(*runtime.client_mod.doq_driver.DoqAsyncDriver, @ptrCast(@alignCast(self.driver.ptr)))),
                .doh3 => try self.resumeQueries(@as(*runtime.client_mod.doh3_driver.Doh3AsyncDriver, @ptrCast(@alignCast(self.driver.ptr)))),
                else => unreachable,
            }
            return;
        }
        if (measured and self.scenario.profile == .reconnect) {
            for (self.latencies, self.rejections) |*latency, *rejection| {
                const begin = runtime.time.monotonicNs();
                self.submitted_count += 1;
                try probe(self.protocol, self.port, sequence[0]);
                latency.* = runtime.time.monotonicNs() - begin;
                rejection.* = false;
                self.completed_count += 1;
            }
            return;
        }
        const pressure = self.scenario.suite == .pressure;
        const window = @min(if (!measured and pressure) 1 else self.scenario.inflight_per_client, total);
        const tokens = try a.alloc(u64, window);
        defer a.free(tokens);
        @memset(tokens, 0);
        const starts = try a.alloc(u64, window);
        defer a.free(starts);
        errdefer for (tokens) |token| if (token != 0) self.driver.cancel(token);
        var out: std.ArrayList(runtime.client_mod.async_driver.QueryResponse) = .empty;
        defer {
            for (out.items) |*response| response.body.deinit();
            out.deinit(a);
        }
        try out.ensureTotalCapacity(a, window);
        var submitted: usize = 0;
        var completed: usize = 0;
        var ready: runtime.client_mod.async_driver.DriverReady = .{};
        while (completed < total) {
            // Resolve ALPN on one request, then warm the same connection pool used for timing.
            const discovering = !measured and completed == 0 and self.scenario.upstream.auto();
            // Refill free slots rather than waiting for a whole batch's slowest response.
            for (tokens, starts) |*token, *begin| {
                if (discovering and submitted != 0) break;
                if (token.* != 0 or submitted == total) continue;
                begin.* = runtime.time.monotonicNs();
                try self.driver.submit(.{
                    .token = submitted + 1,
                    .request_id = "BENCH001".*,
                    .dns_query = sequence[submitted % sequence.len].packet,
                    .deadline_ns = begin.* + 5 * std.time.ns_per_s,
                }, a);
                token.* = submitted + 1;
                submitted += 1;
                if (measured) self.submitted_count = submitted;
            }
            const now = runtime.time.monotonicNs();
            const deadline = self.driver.nextDeadlineNs();
            const result = if (!ready.hasAny() and deadline != null and deadline.? <= now)
                self.driver.onTimeout(now, a, &out)
            else
                self.driver.onEvent(now, ready, a, &out);
            ready = .{};
            while (out.pop()) |value| {
                var response = value;
                defer response.body.deinit();
                const slot = std.mem.indexOfScalar(u64, tokens, response.token) orelse return error.UnexpectedCompletion;
                if (response.drop) return error.NoResponse;
                const rejected = if (response.err) |err| http_failure: {
                    if (!measured or !pressure) return err;
                    const stream_rejected = self.scenario.profile == .streams and (err == error.HttpError or err == error.ConnectionClosed);
                    if (err != error.HttpError and !stream_rejected) return err;
                    break :http_failure true;
                } else try sequence[(response.token - 1) % sequence.len].rejected(response.body.slice(), measured and pressure);
                if (measured) {
                    if (rejected) {
                        if (response.err != null) self.http_errors += 1 else self.servfail += 1;
                    }
                    self.completed_count += 1;
                    self.latencies[completed] = runtime.time.monotonicNs() - starts[slot];
                    self.rejections[completed] = rejected;
                }
                tokens[slot] = 0;
                completed += 1;
            }
            if (completed == total) break;
            try result;
            if ((!discovering or completed != 0) and submitted < total and std.mem.indexOfScalar(u64, tokens, 0) != null) continue;
            var wake_at: u64 = std.math.maxInt(u64);
            for (tokens, starts) |token, begin| if (token != 0) {
                wake_at = @min(wake_at, begin + 5 * std.time.ns_per_s);
            };
            ready = try query.waitReady(self.driver, wake_at, null);
        }
        try std.testing.expectEqual(total, submitted);
        for (tokens) |token| try std.testing.expectEqual(0, token);
    }

    fn run(self: *@This()) void {
        const round = self.round;
        if (self.scenario.suite != .pressure) self.warmup();
        if (round.waitForStart()) {
            self.requests(true) catch |err| {
                self.failure = err;
            };
        }
        if (round.done_count.fetchAdd(1, .acq_rel) + 1 == round.count) round.done.set(std.testing.io);
    }
};

test "benchmark: cleanup releases a partially started round without sending requests" {
    var round = Round{ .count = 2 };
    round.start.set(std.testing.io);
    try std.testing.expect(!round.waitForStart());
}
