// Async DNS driver ownership, failure, timeout, and lifecycle tests.

const std = @import("std");
const candidates_fixture = @import("../../../support/dns/doh_candidates.zig");
const lane_fixture = @import("../../../support/upstream/runtime_lane.zig");
const wizdns = @import("wizdns");
const ti = wizdns.internals;

const test_clients = ti.outbound.dns_client;
const udp_driver = test_clients.udp;
const tcp_client = test_clients.tcp;
const dot_client = test_clients.dot;
const doh_auto_driver = test_clients.doh_auto_driver;
const doh1_driver = test_clients.doh1_driver;
const doh2_driver = test_clients.doh2_driver;
const doh2_client = test_clients.doh2_client;
const doh3_driver = test_clients.doh3_driver;
const doh3_client = test_clients.doh3_client;
const doh3_stream = test_clients.doh3_stream;
const doq_driver = test_clients.doq_driver;
const doq_client = test_clients.doq_client;
const doq_stream = test_clients.doq_stream;
const async_driver = test_clients.async_driver;
const async_request_tracker = test_clients.async_request_tracker;
const tls_resumption = test_clients.tls_resumption;
const quic_tls = test_clients.quic_tls;
const compat_time = @import("wizdns").platform.compat.time;
const tls_context = ti.transport.tls.context;

fn makeQueryRequest(token: async_driver.QueryToken, deadline_ns: u64) async_driver.QueryRequest {
    return .{
        .token = token,
        .request_id = .{ 1, 2, 3, 4, 5, 6, 7, 8 },
        .dns_query = &[_]u8{ 0x12, 0x34 },
        .deadline_ns = deadline_ns,
    };
}

fn tlsConfig() tls_context.TLSConfig {
    return .{ .server_name = "dns.example" };
}

const NegotiationFallbackDriver = struct {
    last_ready: async_driver.DriverReady = .{},
    deinitialized: bool = false,
    reset_count: usize = 0,
    ready_token: ?async_driver.QueryToken = null,
    snapshot: async_driver.DriverMetricsSnapshot = .{},
    ready_response: ?async_driver.QueryResponse = null,

    fn asDriver(self: *NegotiationFallbackDriver) async_driver.AsyncDriver {
        return .{
            .ptr = self,
            .vtable = &.{
                .submit = submit,
                .cancel = cancel,
                .next_deadline_ns = nextDeadlineNs,
                .poll_fd = pollFd,
                .on_event = onEvent,
                .on_timeout = onTimeout,
                .metrics = metrics,
                .reset = reset,
                .bind_retirement = bindRetirement,
                .deinit = deinit,
            },
        };
    }

    fn submit(_: *anyopaque, _: async_driver.QueryRequest, _: std.mem.Allocator) anyerror!void {}
    fn cancel(_: *anyopaque, _: async_driver.QueryToken) void {}
    fn nextDeadlineNs(_: *anyopaque) ?u64 {
        return null;
    }
    fn pollFd(_: *anyopaque) ?async_driver.DriverFd {
        return null;
    }
    fn onEvent(ptr: *anyopaque, _: u64, io_ready: async_driver.DriverReady, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) anyerror!void {
        const self: *NegotiationFallbackDriver = @ptrCast(@alignCast(ptr));
        self.last_ready = io_ready;
        if (self.ready_response) |response| {
            try out.append(allocator, response);
            self.ready_response = null;
            if (response.err) |err| return err;
            return;
        }
        if (self.ready_token) |token| {
            try out.append(allocator, .{ .token = token, .err = error.HttpError });
            self.ready_token = null;
            return;
        }
        return error.AlpnNegotiatedH2;
    }
    fn onTimeout(_: *anyopaque, _: u64, _: std.mem.Allocator, _: *std.ArrayList(async_driver.QueryResponse)) anyerror!void {
        return error.AlpnNegotiatedH2;
    }
    fn metrics(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *NegotiationFallbackDriver = @ptrCast(@alignCast(ptr));
        return self.snapshot;
    }
    fn bindRetirement(_: *anyopaque, _: @FieldType(test_clients.protocol.ProtocolConfig, "socket_retirement")) void {}
    fn reset(ptr: *anyopaque) void {
        const self: *NegotiationFallbackDriver = @ptrCast(@alignCast(ptr));
        if (self.ready_response) |*response| response.body.deinit();
        self.ready_response = null;
        self.ready_token = null;
        self.reset_count += 1;
        const reuse = self.snapshot.connection_reuse_total;
        self.snapshot = .{ .connection_reuse_total = reuse };
    }
    fn deinit(ptr: *anyopaque) void {
        const self: *NegotiationFallbackDriver = @ptrCast(@alignCast(ptr));
        if (self.ready_response) |*response| response.body.deinit();
        self.ready_response = null;
        self.deinitialized = true;
    }
};

test "outbound fixture: failed response publication retains body until driver cleanup" {
    var body_allocator = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var driver = NegotiationFallbackDriver{ .ready_response = .{
        .token = 1,
        .body = async_driver.ResponseBody.allocatorOwned(body_allocator.allocator(), try body_allocator.allocator().dupe(u8, "pending")),
    } };
    defer driver.asDriver().deinit();
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(std.testing.allocator);
    }
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, driver.asDriver().onEvent(0, .{}, failing.allocator(), &out));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expect(driver.ready_response != null);
    try std.testing.expectEqual(@as(usize, 0), body_allocator.freed_bytes);
    driver.asDriver().deinit();
    try std.testing.expect(driver.ready_response == null);
    try std.testing.expectEqual(body_allocator.allocated_bytes, body_allocator.freed_bytes);
}

test "outbound.dns_client: doh auto preserves ready result at deadline" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    var ready = NegotiationFallbackDriver{ .ready_token = 92 };
    defer driver.asDriver().deinit();
    candidates_fixture.replaceActive(driver, ready.asDriver());
    const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(92, deadline), allocator);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onEvent(deadline, .{ .readable = true, .writable = false }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(error.HttpError, out.items[0].err.?);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
}

fn initAndDeinitDohAuto(allocator: std.mem.Allocator) !void {
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .alpn_protocols = &.{ "h3", "h2", "http/1.1" },
        },
    });
    driver.asDriver().deinit();
}

test "outbound.dns_client doh auto: candidate build releases partial allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initAndDeinitDohAuto, .{});
}

test "outbound.dns_client tracker: untracked ready result releases response body" {
    const Result = union(enum) {
        pending,
        ready: []u8,
        failed: anyerror,
    };

    async_request_tracker.discardUntrackedResult(
        std.testing.allocator,
        Result{ .ready = try std.testing.allocator.dupe(u8, "dns") },
    );
}

test "outbound.dns_client tls resumption: handshake failures discard cached session" {
    try std.testing.expect(tls_resumption.shouldDiscardAfterHandshakeFailure(error.SSLConnectFailed));
    try std.testing.expect(tls_resumption.shouldDiscardAfterHandshakeFailure(error.HandshakeTimeout));
    try std.testing.expect(tls_resumption.shouldDiscardAfterHandshakeFailure(error.Timeout));
    try std.testing.expect(tls_resumption.shouldDiscardAfterHandshakeFailure(error.NgtcpConnectionFailed));
    try std.testing.expect(tls_resumption.shouldDiscardAfterHandshakeFailure(error.Nghttp3ConnectionFailed));
    try std.testing.expect(!tls_resumption.shouldDiscardAfterHandshakeFailure(error.ConnectionClosed));

    var cached: ?*@import("wizdns").platform.bindings.ssl.SSL_SESSION = null;
    tls_resumption.discard(&cached);
    try std.testing.expect(cached == null);
}

test "outbound.dns_client QUIC TLS rejects malformed ALPN wire data" {
    try std.testing.expectError(error.SSLSetALPNFailed, quic_tls.initClientSslCtx(
        std.testing.allocator,
        .{ .insecure_skip_verify = true },
        &.{0},
    ));
}

test "outbound.dns_client QUIC TLS uses the default ALPN only for an absent or empty list" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.SSLSetALPNFailed, quic_tls.initClientSslCtx(
        allocator,
        .{ .insecure_skip_verify = true, .alpn_protocols = &.{} },
        &.{0},
    ));
    const ctx = try quic_tls.initClientSslCtx(allocator, .{
        .insecure_skip_verify = true,
        .alpn_protocols = &.{"h3"},
    }, &.{0});
    defer wizdns.platform.bindings.ssl.SSL_CTX_free(ctx);
}

test "outbound.dns_client driver: udp reports full internal id capacity" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = std.math.maxInt(u16),
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();

    const snapshot = driver.asDriver().metrics();
    try std.testing.expect(snapshot.multiplexed_connection_active);
    try std.testing.expect(snapshot.multiplexed_connection_ready);
    try std.testing.expect(snapshot.multiplexed_peer_capacity_known);
    try std.testing.expectEqual(@as(usize, std.math.maxInt(u16)), snapshot.multiplexed_peer_stream_capacity);
}

test "outbound.dns_client driver: udp prepares stable request storage before submission" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = 53,
        .request_capacity = 8,
    });
    defer driver.asDriver().deinit();

    try std.testing.expectEqual(@as(usize, 8), driver.config.request_capacity);
    try std.testing.expectEqual(8, driver.requests.storage.records.records.len);
}

test "outbound.dns_client driver: udp canceled sends stay within the admission budget" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = 53,
        .request_capacity = 2,
    });
    defer driver.asDriver().deinit();
    const reserved = driver.requests.storage.records.records.ptr;
    const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(1, deadline), allocator);
    const first = driver.requests.send_queue.head.?;
    for (2..258) |token| {
        try driver.asDriver().submit(makeQueryRequest(token, deadline), allocator);
        try std.testing.expect(driver.requests.send_queue.len <= driver.config.request_capacity);
        try std.testing.expectEqual(reserved, driver.requests.storage.records.records.ptr);
        try std.testing.expectEqual(first, driver.requests.send_queue.head.?);
        const latest = driver.requests.send_queue.tail.?;
        const active_id = driver.requests.findByToken(token).?.id();
        try std.testing.expectEqual(active_id, latest.id());
        try std.testing.expectEqual(token, latest.query_token);
        driver.asDriver().cancel(token);
    }
    driver.asDriver().cancel(1);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.send_queue.len);
}

test "outbound.dns_client driver: UDP indexed timeout queue releases expired state" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();

    const now_ns = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(51, now_ns - std.time.ns_per_ms), allocator);
    try driver.asDriver().submit(makeQueryRequest(52, now_ns - std.time.ns_per_ms), allocator);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.asDriver().onTimeout(now_ns, allocator, &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.live_count);

    var saw_51 = false;
    var saw_52 = false;
    for (out.items) |*resp| {
        try std.testing.expectEqual(error.Timeout, resp.err.?);
        if (resp.token == 51) saw_51 = true;
        if (resp.token == 52) saw_52 = true;
    }
    try std.testing.expect(saw_51);
    try std.testing.expect(saw_52);
}

test "outbound.dns_client driver: sent UDP timeout quarantines its internal id" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = 53,
        .timeout_ms = 10,
        .request_capacity = 1,
    });
    defer driver.asDriver().deinit();

    const now_ns = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(56, now_ns - std.time.ns_per_ms), allocator);
    const internal_id = (driver.requests.findByToken(56) orelse return error.TestExpectedInternalId).id();
    driver.requests.markSent(driver.requests.findById(internal_id).?);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.asDriver().onTimeout(now_ns, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.live_count);
    try std.testing.expectEqual(@as(usize, 1), (driver.requests.ids.count - driver.requests.live_count));
    try std.testing.expect((driver.requests.ids.get(internal_id) != null));
    try std.testing.expectError(error.UpstreamBusy, driver.asDriver().submit(makeQueryRequest(57, now_ns + std.time.ns_per_s), allocator));

    try driver.asDriver().onTimeout(now_ns + 10 * std.time.ns_per_ms, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), (driver.requests.ids.count - driver.requests.live_count));
    try std.testing.expect(!(driver.requests.ids.get(internal_id) != null));
}

test "outbound.dns_client driver: udp transport failure completes each request once" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();

    const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(41, deadline), allocator);
    try driver.asDriver().submit(makeQueryRequest(42, deadline), allocator);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.requests.failAll(error.ConnectionReset, allocator, &out);

    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.live_count);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.send_queue.len);
    for (out.items) |response| try std.testing.expectEqual(error.ConnectionReset, response.err.?);

    try driver.requests.failAll(error.ConnectionReset, allocator, &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
}

test "outbound.dns_client driver: udp timeout keeps request when completion append fails" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();

    const now_ns = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(53, now_ns - std.time.ns_per_ms), allocator);
    const internal_id = (driver.requests.findByToken(53) orelse return error.TestExpectedInternalId).id();

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    var failing_allocator = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, driver.asDriver().onTimeout(now_ns, failing_allocator.allocator(), &out));
    try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);
    try std.testing.expect(driver.requests.findById(internal_id) != null);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    try driver.asDriver().onTimeout(now_ns, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.live_count);
    try std.testing.expect(driver.requests.findById(internal_id) == null);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 53), out.items[0].token);
    try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
}

test "outbound.dns_client driver: udp timeout schedules sent id quarantine before later request" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .address = "127.0.0.1",
        .port = 53,
        .timeout_ms = 10,
        .request_capacity = 2,
    });
    defer driver.asDriver().deinit();

    const now_ns = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(54, now_ns - std.time.ns_per_ms), allocator);
    try driver.asDriver().submit(makeQueryRequest(55, now_ns + std.time.ns_per_s), allocator);
    const expired_id = (driver.requests.findByToken(54) orelse return error.TestExpectedInternalId).id();
    driver.requests.markSent(driver.requests.findById(expired_id).?);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onTimeout(now_ns, allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);
    try std.testing.expectEqual(@as(usize, 1), (driver.requests.ids.count - driver.requests.live_count));
    try std.testing.expectEqual(now_ns + 10 * std.time.ns_per_ms, driver.asDriver().nextDeadlineNs().?);
}

test "outbound.dns_client driver: udp removing earliest request refreshes deadline" {
    const allocator = std.testing.allocator;
    const driver = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer driver.asDriver().deinit();

    const now_ns = compat_time.monotonicNs();
    const first_deadline = now_ns + std.time.ns_per_s;
    const second_deadline = now_ns + 2 * std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(54, first_deadline), allocator);
    try driver.asDriver().submit(makeQueryRequest(55, second_deadline), allocator);
    try std.testing.expectEqual(first_deadline, driver.asDriver().nextDeadlineNs().?);

    const first_id = (driver.requests.findByToken(54) orelse return error.TestExpectedInternalId).id();
    const first = driver.requests.findById(first_id) orelse return error.TestExpectedRequest;
    const removed = driver.requests.removeRecord(first);
    defer allocator.free(removed.dns_query);

    try std.testing.expectEqual(second_deadline, driver.asDriver().nextDeadlineNs().?);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.asDriver().onTimeout(now_ns + std.time.ns_per_ms, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectEqual(second_deadline, driver.asDriver().nextDeadlineNs().?);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);

    try driver.asDriver().onTimeout(first_deadline + 1, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectEqual(second_deadline, driver.asDriver().nextDeadlineNs().?);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.live_count);
}

test "outbound.dns_client stream drivers: ready TCP and DoT report pipeline capacity" {
    const allocator = std.testing.allocator;
    const now_ns = compat_time.monotonicNs();

    const tcp = try tcp_client.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer tcp.asDriver().deinit();
    tcp.connected = true;
    tcp.last_used_ns = now_ns;

    const tcp_metrics = tcp.asDriver().metrics();
    try std.testing.expect(tcp_metrics.multiplexed_connection_active);
    try std.testing.expect(tcp_metrics.multiplexed_connection_ready);
    try std.testing.expect(tcp_metrics.multiplexed_peer_capacity_known);
    try std.testing.expectEqual(@as(usize, 4), tcp_metrics.multiplexed_peer_stream_capacity);

    const dot = try dot_client.DotAsyncDriver.init(allocator, .{
        .protocol = .dot,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer dot.asDriver().deinit();
    dot.phase = .active;
    dot.last_used_ns = now_ns;

    const dot_metrics = dot.asDriver().metrics();
    try std.testing.expect(dot_metrics.multiplexed_connection_active);
    try std.testing.expect(dot_metrics.multiplexed_connection_ready);
    try std.testing.expect(dot_metrics.multiplexed_peer_capacity_known);
    try std.testing.expectEqual(@as(usize, 4), dot_metrics.multiplexed_peer_stream_capacity);
}

test "outbound.dns_client stream drivers: TCP and DoT consume lane-owned submit" {
    const allocator = std.testing.allocator;
    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;

    const tcp = try tcp_client.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer tcp.asDriver().deinit();
    const tcp_query = try allocator.dupe(u8, &[_]u8{ 0x12, 0x34 });
    var tcp_request: async_driver.OwnedQueryRequest = .{
        .token = 93,
        .request_id = .{ 1, 2, 3, 4, 5, 6, 7, 8 },
        .dns_query = tcp_query,
        .deadline_ns = deadline_ns,
    };
    try tcp.asDriver().submitOwned(&tcp_request, allocator);
    try std.testing.expectEqual(@as(usize, 0), tcp_request.dns_query.len);
    try std.testing.expectEqual(@as(usize, 1), tcp.requests.pending.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 93), tcp.requests.pending.head.?.token);

    const dot = try dot_client.DotAsyncDriver.init(allocator, .{
        .protocol = .dot,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer dot.asDriver().deinit();
    const dot_query = try allocator.dupe(u8, &[_]u8{ 0x56, 0x78 });
    var dot_request: async_driver.OwnedQueryRequest = .{
        .token = 94,
        .request_id = .{ 8, 7, 6, 5, 4, 3, 2, 1 },
        .dns_query = dot_query,
        .deadline_ns = deadline_ns,
    };
    try dot.asDriver().submitOwned(&dot_request, allocator);
    try std.testing.expectEqual(@as(usize, 0), dot_request.dns_query.len);
    try std.testing.expectEqual(@as(usize, 1), dot.requests.pending.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 94), dot.requests.pending.head.?.token);
}

test "outbound.dns_client DoH2 and DoH3 drivers own submitted request storage" {
    const allocator = std.testing.allocator;
    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;

    const h2 = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer h2.asDriver().deinit();

    const h2_owned = try allocator.dupe(u8, &[_]u8{ 0x12, 0x34 });
    var h2_request: async_driver.OwnedQueryRequest = .{
        .token = 95,
        .request_id = @splat(0),
        .dns_query = h2_owned,
        .deadline_ns = deadline_ns,
    };
    try h2.asDriver().submitOwned(&h2_request, allocator);
    try std.testing.expectEqual(@as(usize, 0), h2_request.dns_query.len);
    try std.testing.expectEqual(h2_owned.ptr, h2.client.pending_streams.head.?.request_data.ptr);

    const h2_borrowed = [_]u8{ 0x56, 0x78 };
    try h2.asDriver().submit(.{
        .token = 96,
        .request_id = @splat(0),
        .dns_query = &h2_borrowed,
        .deadline_ns = deadline_ns,
    }, allocator);
    try std.testing.expect(h2.client.pending_streams.head.?.pending_link.next.?.request_data.ptr != h2_borrowed[0..].ptr);

    const h3 = try doh3_driver.Doh3AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer {
        h3.client.conn = null;
        h3.asDriver().deinit();
    }
    h3.client.conn = @ptrFromInt(0x1000);
    h3.client.last_used_ns = compat_time.monotonicNs();

    const h3_owned = try allocator.dupe(u8, &[_]u8{ 0x9a, 0xbc });
    var h3_request: async_driver.OwnedQueryRequest = .{
        .token = 97,
        .request_id = @splat(0),
        .dns_query = h3_owned,
        .deadline_ns = deadline_ns,
    };
    try h3.asDriver().submitOwned(&h3_request, allocator);
    try std.testing.expectEqual(@as(usize, 0), h3_request.dns_query.len);
    try std.testing.expectEqual(h3_owned.ptr, h3.client.pending_streams.head.?.request_data.ptr);

    const h3_borrowed = [_]u8{ 0xde, 0xf0 };
    try h3.asDriver().submit(.{
        .token = 98,
        .request_id = @splat(0),
        .dns_query = &h3_borrowed,
        .deadline_ns = deadline_ns,
    }, allocator);
    try std.testing.expect(h3.client.pending_streams.head.?.pending_link.next.?.request_data.ptr != h3_borrowed[0..].ptr);
}

test "outbound.dns_client driver: doh auto cancel releases idle outer request state" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .alpn_protocols = &[_][]const u8{"h2"},
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(3, deadline_ns), allocator);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expect(driver.inner != null);
    try std.testing.expectEqual(deadline_ns, driver.asDriver().nextDeadlineNs().?);

    driver.asDriver().cancel(3);

    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.storage.index.count());
    try std.testing.expect(driver.inner == null);
    try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
    try std.testing.expect(driver.asDriver().pollFd() == null);
}

test "outbound.dns_client driver: doh auto cancel removes one request while peers remain" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .alpn_protocols = &[_][]const u8{"http/1.1"},
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(4, deadline_ns), allocator);
    try driver.asDriver().submit(makeQueryRequest(5, deadline_ns), allocator);

    driver.asDriver().cancel(4);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 5), driver.requests.head.?.token);
    try std.testing.expect(driver.requests.get(5) != null);
    try std.testing.expect(driver.requests.get(4) == null);
    try std.testing.expect(driver.inner != null);
}

test "outbound.dns_client driver: doh auto first h1 submit is not duplicated" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .alpn_protocols = &[_][]const u8{"http/1.1"},
        },
    });
    defer driver.asDriver().deinit();

    try driver.asDriver().submit(makeQueryRequest(30, compat_time.monotonicNs() + std.time.ns_per_s), allocator);

    const inner = driver.inner orelse return error.TestExpectedInnerDriver;
    const h1: *doh1_driver.Doh1AsyncDriver = @ptrCast(@alignCast(inner.ptr));
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 1), h1.requests.count);
    try std.testing.expectEqual(@as(usize, 1), h1.client.pending_requests.len);
}

test "outbound.dns_client driver: doh auto falls back with concurrent pending requests" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .alpn_protocols = &.{ "http/1.1", "h2" },
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(34, deadline_ns), allocator);
    try driver.asDriver().submit(makeQueryRequest(35, deadline_ns), allocator);

    var negotiation_driver: NegotiationFallbackDriver = .{};
    candidates_fixture.replaceActive(driver, negotiation_driver.asDriver());

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onEvent(compat_time.monotonicNs(), .{ .readable = true, .writable = true, .terminal = true, .auxiliary = true }, allocator, &out);

    try std.testing.expectEqual(async_driver.DriverReady{ .readable = true, .writable = true, .terminal = true, .auxiliary = true }, negotiation_driver.last_ready);
    try std.testing.expectEqual(1, negotiation_driver.reset_count);
    try std.testing.expect(!negotiation_driver.deinitialized);
    try std.testing.expectEqual(@as(usize, 1), driver.current_candidate_index);
    try std.testing.expectEqual(@as(usize, 2), driver.requests.count);
    const inner = driver.inner orelse return error.TestExpectedInnerDriver;
    const h2: *doh2_driver.DohAsyncDriver = @ptrCast(@alignCast(inner.ptr));
    try std.testing.expectEqual(@as(usize, 2), h2.requests.count);
}

test "outbound.dns_client driver: doh auto expired request completes timeout immediately" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .alpn_protocols = &[_][]const u8{"h2"},
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() - std.time.ns_per_ms;
    try driver.asDriver().submit(makeQueryRequest(31, deadline_ns), allocator);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.asDriver().onTimeout(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.storage.index.count());
    try std.testing.expect(driver.inner == null);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 31), out.items[0].token);
    try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
}

test "outbound.dns_client driver: doh auto removal updates swapped token index" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .alpn_protocols = &[_][]const u8{"h2"},
        },
    });
    defer driver.asDriver().deinit();

    const now_ns = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(32, now_ns - std.time.ns_per_ms), allocator);
    try driver.asDriver().submit(makeQueryRequest(33, now_ns + std.time.ns_per_s), allocator);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onTimeout(now_ns, allocator, &out);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 33), driver.requests.head.?.token);
    try std.testing.expect(driver.requests.get(33) != null);
}

test "outbound.dns_client driver: doh1 submit queues without synchronous connect" {
    const allocator = std.testing.allocator;
    const driver = try doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh1,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(4, deadline_ns), allocator);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 1), driver.client.pending_requests.len);

    try std.testing.expect(!driver.client.connected);
    try std.testing.expect(driver.client.socket_fd == null);
    try std.testing.expect(driver.client.tls_session == null);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expectEqual(deadline_ns, driver.asDriver().nextDeadlineNs().?);
}

test "outbound.dns_client driver: doh1 socks5 submit does not start proxy connect" {
    const allocator = std.testing.allocator;
    const driver = try doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh1,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
        .proxy = .{
            .address = "127.0.0.1",
            .port = 1080,
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(5, deadline_ns), allocator);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 1), driver.client.pending_requests.len);
    try std.testing.expect(driver.client.proxy_connect == null);
    try std.testing.expect(driver.client.socket_fd == null);
    try std.testing.expect(driver.client.tls_session == null);
    try std.testing.expect(driver.asDriver().pollFd() == null);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onEvent(compat_time.monotonicNs(), .{}, allocator, &out);

    try std.testing.expect(driver.client.proxy_connect != null);
    try std.testing.expect(driver.asDriver().pollFd() != null);
}

test "outbound.dns_client driver: tcp socks5 submit does not start proxy connect" {
    const allocator = std.testing.allocator;
    const driver = try tcp_client.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
        .proxy = .{
            .address = "127.0.0.1",
            .port = 1080,
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(6, deadline_ns), allocator);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.pending.len);
    try std.testing.expect(driver.proxy_connect == null);
    try std.testing.expect(driver.socket_fd == null);
    try std.testing.expect(!driver.connecting);
    try std.testing.expect(!driver.connected);
    try std.testing.expect(driver.asDriver().pollFd() == null);
}

test "outbound.dns_client driver: dot socks5 submit does not start proxy connect" {
    const allocator = std.testing.allocator;
    const driver = try dot_client.DotAsyncDriver.init(allocator, .{
        .protocol = .dot,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
        .proxy = .{
            .address = "127.0.0.1",
            .port = 1080,
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(7, deadline_ns), allocator);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.pending.len);
    try std.testing.expect(driver.proxy_connect == null);
    try std.testing.expect(driver.socket_fd == null);
    try std.testing.expect(driver.tls_session == null);
    try std.testing.expect(driver.phase == .idle);
    try std.testing.expect(driver.asDriver().pollFd() == null);
}

test "outbound.dns_client driver: active dot polls only the TLS requested direction" {
    const allocator = std.testing.allocator;
    const driver = try dot_client.DotAsyncDriver.init(allocator, .{
        .protocol = .dot,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    var pair = try @import("../../../support/tls/nonblocking_pair.zig").Pair.init();
    defer pair.deinit();
    driver.socket_fd = pair.takeServerSocket();
    driver.tls_session = pair.server.take();
    driver.phase = .active;
    const now = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(27, now + std.time.ns_per_s), allocator);
    try std.testing.expect(try driver.requests.moveNext());

    driver.write_needs_read = true;
    const read = driver.asDriver().pollFd().?;
    try std.testing.expect(read.interest.read);
    try std.testing.expect(!read.interest.write);

    const req = driver.requests.inflight.head.?;
    req.send_off = req.framed_query.len;
    driver.write_needs_read = false;
    driver.read_needs_write = true;
    const write = driver.asDriver().pollFd().?;
    try std.testing.expect(!write.interest.read);
    try std.testing.expect(write.interest.write);

    try std.testing.expectEqual(1, try pair.client.write("\x00"));
    try wizdns.platform.compat.net.waitReadable(driver.socket_fd.?, 1000);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onTimeout(now, allocator, &out);
    try std.testing.expect(driver.asDriver().pollFd().?.interest.write);
    try driver.asDriver().onEvent(now, .{ .writable = true }, allocator, &out);
    try std.testing.expectEqual(1, req.response_len_read);
    try std.testing.expect(driver.asDriver().pollFd().?.interest.read);
    try std.testing.expect(!driver.asDriver().pollFd().?.interest.write);
}

test "outbound.dns_client driver: doh2 socks5 submit does not start proxy connect" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
        .proxy = .{
            .address = "127.0.0.1",
            .port = 1080,
        },
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(8, deadline_ns), allocator);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 1), driver.client.pending_streams.len);
    try std.testing.expect(driver.client.proxy_connect == null);
    try std.testing.expect(driver.client.socket_fd == null);
    try std.testing.expect(driver.client.tls_session == null);
    try std.testing.expect(driver.client.phase == .idle);
    try std.testing.expect(driver.asDriver().pollFd() == null);
}

test "outbound.dns_client driver: doh2 drainReady emits ready response and computes nearest deadline" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    const handle = try driver.client.objects.acquire(.doh2);
    driver.client.leased_streams += 1;
    handle.* = .{};
    try handle.response_data.appendSlice(allocator, &[_]u8{ 0x00, 0x00, 0x81, 0x80 });
    handle.original_dns_id = 0x1234;
    handle.http_status = 200;
    handle.response_complete = true;
    handle.reaped = true;
    handle.deadline_ns = deadline_ns;
    handle.token = 9;

    const record_9 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_9, .{ .token = 9, .handle = handle });
    driver.client.ready_streams.push(handle);

    try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expectEqual(@as(u64, 0), driver.asDriver().metrics().connection_reuse_total);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*item| item.body.deinit();
        out.deinit(allocator);
    }

    try driver.drainReady(deadline_ns, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 9), out.items[0].token);
    try std.testing.expect(out.items[0].err == null);
    try std.testing.expectEqual(@as(u8, 0x12), out.items[0].body.slice()[0]);
    try std.testing.expectEqual(@as(u8, 0x34), out.items[0].body.slice()[1]);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
}

test "outbound.dns_client driver: doh2 removing earliest request refreshes deadline" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const now_ns = compat_time.monotonicNs();
    const first_deadline = now_ns + std.time.ns_per_s;
    const second_deadline = now_ns + 2 * std.time.ns_per_s;

    const first = try driver.client.objects.acquire(.doh2);
    driver.client.leased_streams += 1;
    first.* = .{};
    try first.response_data.appendSlice(allocator, &[_]u8{ 0x00, 0x00, 0x81, 0x80 });
    first.original_dns_id = 0x1234;
    first.http_status = 200;
    first.response_complete = true;
    first.reaped = true;
    first.deadline_ns = first_deadline;
    first.token = 29;

    const second = try driver.client.objects.acquire(.doh2);
    driver.client.leased_streams += 1;
    second.* = .{};
    second.deadline_ns = second_deadline;
    second.token = 30;

    const record_29 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_29, .{ .token = 29, .handle = first });
    const record_30 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_30, .{ .token = 30, .handle = second });
    driver.client.ready_streams.push(first);
    driver.client.pending_streams.push(second);
    driver.client.schedule.add(second);
    driver.client.schedule.add(second);

    try std.testing.expectEqual(second_deadline, driver.asDriver().nextDeadlineNs().?);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*item| item.body.deinit();
        out.deinit(allocator);
    }

    try driver.drainReady(now_ns, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(second_deadline, driver.asDriver().nextDeadlineNs().?);
}

test "outbound.dns_client driver: doh2 drainReady keeps ready stream when output append cannot reserve" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    const handle = try driver.client.objects.acquire(.doh2);
    driver.client.leased_streams += 1;
    handle.* = .{};
    try handle.response_data.appendSlice(allocator, &[_]u8{ 0x00, 0x00, 0x81, 0x80 });
    handle.original_dns_id = 0x1234;
    handle.http_status = 200;
    handle.response_complete = true;
    handle.reaped = true;
    handle.deadline_ns = deadline_ns;
    handle.token = 19;

    const record_19 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_19, .{ .token = 19, .handle = handle });
    driver.client.ready_streams.push(handle);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*item| item.body.deinit();
        out.deinit(allocator);
    }

    var failing_allocator = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, driver.drainReady(compat_time.monotonicNs(), failing_allocator.allocator(), &out));
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 1), driver.client.ready_streams.len);
    try std.testing.expectEqual(@as(usize, 1), driver.client.readyCount());
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    try driver.drainReady(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 0), driver.client.ready_streams.len);
    try std.testing.expectEqual(@as(usize, 0), driver.client.readyCount());
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 19), out.items[0].token);
}

test "outbound.dns_client driver: invalid ready state completes as failure" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const handle = try driver.client.objects.acquire(.doh2);
    driver.client.leased_streams += 1;
    handle.* = .{};
    driver.client.ready_streams.push(handle);

    const ready = (try driver.client.takeReadyResult(allocator)).?;
    try std.testing.expectEqual(error.InvalidReadyState, ready.result.failed);
    try std.testing.expectEqual(@as(usize, 0), driver.client.ready_streams.len);
    try std.testing.expectEqual(@as(usize, 0), driver.client.readyCount());
}

test "outbound.dns_client driver: doh2 expired request completes timeout immediately" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() - std.time.ns_per_ms;
    const handle = try driver.client.objects.acquire(.doh2);
    driver.client.leased_streams += 1;
    handle.* = .{ .deadline_ns = deadline_ns, .token = 20 };
    const survivor_deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    const survivor = try driver.client.objects.acquire(.doh2);
    driver.client.leased_streams += 1;
    survivor.* = .{ .deadline_ns = survivor_deadline_ns, .token = 21 };

    const record_20 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_20, .{ .token = 20, .handle = handle });
    const record_21 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_21, .{ .token = 21, .handle = survivor });
    driver.client.pending_streams.push(handle);
    driver.client.schedule.add(handle);
    driver.client.pending_streams.push(survivor);
    driver.client.schedule.add(survivor);

    driver.client.schedule.add(handle);
    driver.client.schedule.add(survivor);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.asDriver().onTimeout(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 21), driver.requests.head.?.token);
    try std.testing.expect(driver.requests.get(21) != null);
    try std.testing.expect(!survivor.canceled);
    try std.testing.expect(survivor.failed == null);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 20), out.items[0].token);
    try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
}

test "outbound.dns_client driver: doh2 submit counts connection reuse and cancel clears matching token" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    driver.client.connected = true;
    driver.client.last_used_ns = compat_time.monotonicNs();

    try driver.asDriver().submit(.{
        .token = 11,
        .request_id = .{ 1, 2, 3, 4, 5, 6, 7, 8 },
        .dns_query = &[_]u8{ 0x12, 0x34 },
        .deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s,
    }, allocator);

    try std.testing.expectEqual(@as(u64, 1), driver.asDriver().metrics().connection_reuse_total);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    driver.asDriver().cancel(11);
    try std.testing.expectEqual(0, driver.client.pending_streams.len);
    try std.testing.expect(driver.client.ready_streams.head.?.canceled);
}

test "outbound.dns_client driver: doh2 submit queues request without requiring a live connection" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(31, deadline_ns), allocator);

    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(usize, 1), driver.client.pending_streams.len);
    try std.testing.expect(!driver.client.connected);
    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expectEqual(deadline_ns, driver.asDriver().nextDeadlineNs().?);

    driver.asDriver().cancel(31);
    try std.testing.expectEqual(0, driver.client.pending_streams.len);
    try std.testing.expect(driver.client.ready_streams.head.?.canceled);
}

test "outbound.dns_client driver: doh2 metrics and pending work follow the connection lifetime" {
    const allocator = std.testing.allocator;
    const driver = try doh2_driver.DohAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const nghttp2 = @import("wizdns").platform.bindings.http2;
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_client_new2(&driver.client.session, callbacks, &driver.client, null));
    driver.client.connected = true;
    driver.client.notePeerSettingsReceived();
    driver.connection_reuse_total = 7;
    const snapshot = driver.asDriver().metrics();
    try std.testing.expect(snapshot.multiplexed_connection_active);
    try std.testing.expect(snapshot.multiplexed_connection_ready);
    try std.testing.expect(snapshot.multiplexed_peer_capacity_known);
    try std.testing.expect(snapshot.multiplexed_peer_stream_capacity > 0);
    try std.testing.expectEqual(@as(u64, 7), snapshot.connection_reuse_total);

    driver.client.io_continuation = true;
    try std.testing.expect(driver.asDriver().hasWork());
    try driver.client.drive(driver.asDriver().nextDeadlineNs().?, false, false);
    try std.testing.expect(!driver.asDriver().metrics().multiplexed_connection_active);
    try std.testing.expect(!driver.asDriver().hasWork());
}

test "outbound.dns_client driver: doh3 drainReady cancels expired pending request" {
    const allocator = std.testing.allocator;
    const driver = try doh3_driver.Doh3AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() - std.time.ns_per_ms;
    try driver.asDriver().submit(makeQueryRequest(7, deadline_ns), allocator);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onTimeout(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
    try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 7), out.items[0].token);
    try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
}

test "outbound.dns_client QUIC buffer preparation failure releases acquired stream once" {
    inline for (.{ doq_client.DoqClient, doh3_client.Doh3Client }, .{ .doq, .doh3 }) |Client, kind| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const allocator = failing.allocator();
        var client = try Client.init(std.testing.io, allocator, .{ .protocol = kind, .address = "127.0.0.1", .port = 443, .tls_config = tlsConfig(), .request_capacity = 2 });
        defer {
            client.conn = null;
            client.deinit();
        }
        const ctx = try client.objects.acquire(kind);
        ctx.request_data = try allocator.alloc(u8, if (kind == .doq) 4 else 2);
        client.objects.release(kind, ctx);
        client.conn = @ptrFromInt(0x1000);
        client.last_used_ns = compat_time.monotonicNs();
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        try std.testing.expectError(error.OutOfMemory, client.submitAsync(&.{ 0x12, 0x34, 1 }, std.math.maxInt(u64)));
        try std.testing.expectEqual(0, client.objects.used);
        try std.testing.expectEqual(0, client.leased_streams);
        try std.testing.expectEqual(0, client.pending_streams.len);
        try std.testing.expectEqual(0, client.readyCount());
        try std.testing.expect(failing.has_induced_failure);
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        try std.testing.expectEqual(ctx, try client.submitAsync(&.{ 0x12, 0x34, 1 }, std.math.maxInt(u64)));
        try std.testing.expectEqual(1, client.objects.used);
        try std.testing.expectEqual(1, client.pending_streams.len);
    }
}

test "outbound.dns_client driver: doh3 drainReady accepts 200 response without dns content-type" {
    const allocator = std.testing.allocator;
    const driver = try doh3_driver.Doh3AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    const handle = try driver.client.objects.acquire(.doh3);
    driver.client.leased_streams += 1;
    handle.* = .{
        .allocator = allocator,
        .original_dns_id = 0x1234,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
        .deadline_ns = deadline_ns,
        .request_ctx = .{ .authority = "dns.example", .path = "/dns-query" },
    };

    try handle.response_data.appendSlice(allocator, &.{ 0x12, 0x34 });
    test_clients.doh3_response.applyHeader(handle, ":status", "200");
    test_clients.doh3_response.endStream(handle);
    handle.reaped = true;
    handle.token = 41;

    const record_41 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_41, .{ .token = 41, .handle = handle });
    driver.client.ready_streams.push(handle);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }

    try driver.drainReady(deadline_ns, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expect(out.items[0].err == null);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 41), out.items[0].token);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, out.items[0].body.slice());
}

test "outbound.dns_client driver: doh3 submit cancel metrics and idle wrappers are observable" {
    const allocator = std.testing.allocator;
    const driver = try doh3_driver.Doh3AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);

    const submit_deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    const submitted_handle = try driver.client.objects.acquire(.doh3);
    driver.client.leased_streams += 1;
    submitted_handle.* = .{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
        .deadline_ns = submit_deadline,
        .request_ctx = .{ .authority = "dns.example", .path = "/dns-query" },
    };
    driver.client.pending_streams.push(submitted_handle);
    driver.client.schedule.add(submitted_handle);
    const record_21 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_21, .{ .token = 21, .handle = submitted_handle });
    driver.connection_reuse_total = 1;
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(u64, 1), driver.asDriver().metrics().connection_reuse_total);
    driver.asDriver().cancel(21);
    try std.testing.expectEqual(0, driver.client.pending_streams.len);
    try std.testing.expect(driver.client.ready_streams.head.?.canceled);

    const canceled_handle = driver.client.ready_streams.pop() orelse return error.TestExpectedReadyHandle;
    driver.client.releaseRetainedStream(canceled_handle);
    try std.testing.expectEqual(0, driver.client.leased_streams);
    _ = driver.requests.remove(21).?;
    driver.client.conn = null;

    var manual = doh3_client.Doh3Client.AsyncHandle{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
        .request_ctx = .{ .authority = "dns.example", .path = "/dns-query" },
    };
    defer manual.deinit();

    const manual_deadline = compat_time.monotonicNs() + 2 * std.time.ns_per_s;
    manual.deadline_ns = manual_deadline;
    driver.client.schedule.add(&manual);
    defer driver.client.schedule.remove(&manual);
    manual.token = 22;
    const record_22 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_22, .{ .token = 22, .handle = &manual });
    try std.testing.expectEqual(manual_deadline, driver.asDriver().nextDeadlineNs().?);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    _ = driver.requests.remove(22).?;
    try driver.asDriver().onEvent(compat_time.monotonicNs(), .{}, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try driver.asDriver().onTimeout(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "outbound.dns_client driver: doh3 onEvent delegates into client drive cancel path for active stream" {
    const allocator = std.testing.allocator;
    const driver = try doh3_driver.Doh3AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const peer = try initQuicLoopbackConnection(&driver.client);
    defer @import("wizdns").platform.compat.socket.close(peer);

    const handle = try driver.client.objects.acquire(.doh3);
    driver.client.leased_streams += 1;
    handle.* = .{
        .allocator = allocator,
        .token = 23,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
        .request_ctx = .{ .authority = "dns.example", .path = "/dns-query" },
    };

    handle.active = true;
    driver.client.schedule.mark(handle);
    driver.client.active_streams.push(handle);
    const record_23 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_23, .{ .token = 23, .handle = handle });

    driver.asDriver().cancel(23);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.asDriver().onEvent(compat_time.monotonicNs(), .{ .readable = true, .writable = false }, allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 23), out.items[0].token);
    try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
    try std.testing.expectEqual(@as(usize, 0), driver.client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
}

test "outbound.dns_client driver: doq drainReady emits failed result from reaped handle" {
    const allocator = std.testing.allocator;
    const driver = try doq_driver.DoqAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const handle = try driver.client.objects.acquire(.doq);
    driver.client.leased_streams += 1;
    handle.* = .{
        .allocator = allocator,
        .token = 5,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
        .failed = error.HttpError,
        .reaped = true,
    };

    const record_5 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_5, .{ .token = 5, .handle = handle });
    driver.client.ready_streams.push(handle);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.drainReady(std.math.maxInt(u64), allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 5), out.items[0].token);
    try std.testing.expectEqual(error.HttpError, out.items[0].err.?);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
}

test "outbound.dns_client driver: doq submit cancel metrics deadline and idle wrappers are observable" {
    const allocator = std.testing.allocator;
    const driver = try doq_driver.DoqAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    try std.testing.expect(driver.asDriver().pollFd() == null);
    try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);

    const submit_deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    const submitted_handle = try driver.client.objects.acquire(.doq);
    driver.client.leased_streams += 1;
    submitted_handle.* = .{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
        .deadline_ns = submit_deadline,
    };
    driver.client.pending_streams.push(submitted_handle);
    driver.client.schedule.add(submitted_handle);
    const record_31 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_31, .{ .token = 31, .handle = submitted_handle });
    driver.connection_reuse_total = 1;
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    try std.testing.expectEqual(@as(u64, 1), driver.asDriver().metrics().connection_reuse_total);
    driver.asDriver().cancel(31);
    try std.testing.expectEqual(0, driver.client.pending_streams.len);
    try std.testing.expect(driver.client.ready_streams.head.?.canceled);

    const canceled_handle = driver.client.ready_streams.pop() orelse return error.TestExpectedReadyHandle;
    driver.client.releaseRetainedStream(canceled_handle);
    try std.testing.expectEqual(0, driver.client.leased_streams);
    _ = driver.requests.remove(31).?;
    driver.client.conn = null;

    var manual = doq_client.DoqClient.AsyncHandle{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
    };
    defer {
        allocator.free(manual.request_data);
        manual.response_data.deinit(allocator);
    }

    const manual_deadline = compat_time.monotonicNs() + 2 * std.time.ns_per_s;
    manual.deadline_ns = manual_deadline;
    driver.client.schedule.add(&manual);
    defer driver.client.schedule.remove(&manual);
    manual.token = 32;
    const record_32 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_32, .{ .token = 32, .handle = &manual });
    try std.testing.expectEqual(manual_deadline, driver.asDriver().nextDeadlineNs().?);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    _ = driver.requests.remove(32).?;
    try driver.asDriver().onEvent(compat_time.monotonicNs(), .{}, allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try driver.asDriver().onTimeout(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "outbound.dns_client driver: doq onTimeout delegates into client drive cancel path for active stream" {
    const allocator = std.testing.allocator;
    const driver = try doq_driver.DoqAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();

    const peer = try initQuicLoopbackConnection(&driver.client);
    defer @import("wizdns").platform.compat.socket.close(peer);

    const handle = try driver.client.objects.acquire(.doq);
    driver.client.leased_streams += 1;
    handle.* = .{
        .allocator = allocator,
        .token = 33,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.dupe(u8, "dns"),
    };

    handle.active = true;
    driver.client.schedule.mark(handle);
    driver.client.active_streams.push(handle);
    const record_33 = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record_33, .{ .token = 33, .handle = handle });

    driver.asDriver().cancel(33);

    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);

    try driver.asDriver().onTimeout(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqual(@as(async_driver.QueryToken, 33), out.items[0].token);
    try std.testing.expectEqual(error.Timeout, out.items[0].err.?);
    try std.testing.expectEqual(@as(usize, 0), driver.client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
}

test "outbound.dns_client driver: doh1 ready failure takes precedence over deadline" {
    const allocator = std.testing.allocator;
    const driver = try doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh1,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();
    const deadline = compat_time.monotonicNs() + std.time.ns_per_s;
    try driver.asDriver().submit(makeQueryRequest(91, deadline), allocator);
    const handle = driver.client.pending_requests.pop().?;
    handle.failed = error.HttpError;
    handle.reaped = true;
    driver.client.ready_requests.push(handle);
    try driver.asDriver().submit(makeQueryRequest(93, deadline), allocator);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.drainReady(deadline, allocator, &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    try std.testing.expectEqual(error.HttpError, out.items[0].err.?);
    try std.testing.expectEqual(error.Timeout, out.items[1].err.?);
    try std.testing.expectEqual(@as(usize, 0), driver.client.readyCount());
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
}

test "outbound DoH auto: reports current peer capacity and accumulated reuse" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    var inner = NegotiationFallbackDriver{ .snapshot = .{
        .connection_reuse_total = 3,
        .multiplexed_connection_active = true,
        .multiplexed_connection_ready = true,
        .multiplexed_peer_capacity_known = true,
        .multiplexed_peer_stream_capacity = 64,
    } };
    candidates_fixture.replaceActive(driver, inner.asDriver());
    const inactive: *doh1_driver.Doh1AsyncDriver = @ptrCast(@alignCast(driver.candidates[1].driver.?.ptr));
    inactive.connection_reuse_total = 7;
    defer driver.asDriver().deinit();
    var lane: ti.upstream.resolver.runtime_lane.RuntimeLane = undefined;
    try lane_fixture.init(&lane, allocator, driver.asDriver(), 128);
    defer lane_fixture.deinit(&lane);
    const snapshot = lane.capacitySnapshot();
    try std.testing.expect(snapshot.connection_active);
    try std.testing.expect(snapshot.connection_ready);
    try std.testing.expect(snapshot.peer_capacity_known);
    try std.testing.expectEqual(@as(usize, 64), snapshot.peer_stream_capacity);
    try std.testing.expectEqual(@as(u64, 10), driver.asDriver().metrics().connection_reuse_total);
    inner.snapshot.multiplexed_peer_stream_capacity = 1;
    driver.candidate_confirmed = true;
    lane.refreshCapacitySnapshot();
    try std.testing.expect(!lane.confirmed_http1.load(.acquire));
    inner.snapshot = .{};
    lane.refreshCapacitySnapshot();
    try std.testing.expect(!lane.capacitySnapshot().peer_capacity_known);
    try std.testing.expectEqual(@as(u64, 7), driver.asDriver().metrics().connection_reuse_total);
}

test "outbound DoH auto: candidate activation failure preserves prepared objects and error" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .server_name = "localhost", .alpn_protocols = &.{ "http/1.1", "h2", "h3" } },
    });
    var inner = NegotiationFallbackDriver{ .ready_response = .{ .token = 701, .err = error.AlpnNegotiatedH2 } };
    candidates_fixture.replaceActive(driver, inner.asDriver());
    defer driver.asDriver().deinit();
    const now = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(701, now + std.time.ns_per_s), allocator);
    failing.fail_index = failing.alloc_index;
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(std.testing.allocator);
    try out.append(std.testing.allocator, .{ .token = 700, .err = error.Timeout });
    try std.testing.expectError(error.OutOfMemory, driver.asDriver().onEvent(now, .{ .readable = true, .writable = true }, std.testing.allocator, &out));
    try std.testing.expectEqual(1, out.items.len);
    try std.testing.expectEqual(700, out.items[0].token);
    try std.testing.expectEqual(1, inner.reset_count);
    try std.testing.expect(!inner.deinitialized);
    try std.testing.expectEqual(@as(usize, 1), driver.current_candidate_index);
    try std.testing.expect(driver.inner == null);
    // Recovery of allocator capacity must not make an observation activate a candidate.
    failing.fail_index = std.math.maxInt(usize);
    const allocations = failing.alloc_index;
    for (0..2) |_| {
        try std.testing.expect(driver.asDriver().pollFd() == null);
        try std.testing.expect(driver.inner == null);
        try std.testing.expectEqual(now + std.time.ns_per_s, driver.asDriver().nextDeadlineNs().?);
    }
    try std.testing.expectEqual(allocations, failing.alloc_index);
    try std.testing.expectEqual(@as(usize, 1), driver.current_candidate_index);
    try std.testing.expectEqual(@as(usize, 1), driver.requests.count);
    driver.asDriver().cancel(701);
    try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
}

test "outbound DoH auto: untracked results release through the declared body allocator" {
    for ([_]bool{ false, true }) |driver_owned| {
        var driver_alloc = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var caller_alloc = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const allocator = driver_alloc.allocator();
        const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
            .request_capacity = 4,
            .protocol = .doh,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = tlsConfig(),
        });
        var inner = NegotiationFallbackDriver{};
        candidates_fixture.replaceActive(driver, inner.asDriver());
        defer driver.asDriver().deinit();
        const now = compat_time.monotonicNs();
        try driver.asDriver().submit(makeQueryRequest(710, now + std.time.ns_per_s), allocator);
        const body_allocator = if (!driver_owned) caller_alloc.allocator() else allocator;
        inner.ready_response = .{ .token = 711, .body = async_driver.ResponseBody.allocatorOwned(body_allocator, try body_allocator.dupe(u8, "stale")) };
        const driver_freed = driver_alloc.freed_bytes;
        const caller_freed = caller_alloc.freed_bytes;
        var out: std.ArrayList(async_driver.QueryResponse) = .empty;
        defer out.deinit(caller_alloc.allocator());
        try driver.asDriver().onEvent(now, .{ .readable = true, .writable = false }, caller_alloc.allocator(), &out);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try std.testing.expectEqual(@as(usize, if (driver_owned) 5 else 0), driver_alloc.freed_bytes - driver_freed);
        try std.testing.expectEqual(@as(usize, if (!driver_owned) 5 else 0), caller_alloc.freed_bytes - caller_freed);
    }
}

test "outbound DoH1: TLS wait direction overrides HTTP request progress" {
    const allocator = std.testing.allocator;
    var pair = try @import("../../../support/tls/nonblocking_pair.zig").Pair.init();
    defer pair.deinit();
    const driver = try doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh1,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();
    driver.client.socket_fd = pair.takeServerSocket();
    driver.client.tls_session = pair.server.take();
    driver.client.phase = .active;
    driver.client.connected = true;
    driver.client.last_used_ns = compat_time.monotonicNs();
    try driver.asDriver().submit(makeQueryRequest(801, compat_time.monotonicNs() + std.time.ns_per_s), allocator);
    const req = driver.client.pending_requests.head.?;
    while (driver.client.pending_requests.pop() != null) {}
    driver.client.active_request = req;
    driver.client.pending_io_wait = .read;
    const read = driver.asDriver().pollFd().?;
    try std.testing.expect(read.interest.read);
    try std.testing.expect(!read.interest.write);
    req.request_offset = req.request_data.items.len;
    driver.client.pending_io_wait = .write;
    const write = driver.asDriver().pollFd().?;
    try std.testing.expect(write.interest.write);
    try std.testing.expect(!write.interest.read);
    driver.client.pending_io_wait = .none;
    try std.testing.expect(driver.asDriver().pollFd().?.interest.read);

    const reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\x00\x00";
    try std.testing.expectEqual(reply.len, try pair.client.write(reply));
    try wizdns.platform.compat.net.waitReadable(driver.client.socket_fd.?, 1000);
    // Resume a TLS read that previously requested write readiness.
    driver.client.pending_io_wait = .write;
    try driver.client.drive(compat_time.monotonicNs(), false, false);
    try std.testing.expect(driver.asDriver().pollFd().?.interest.write);
    try driver.client.drive(compat_time.monotonicNs(), false, true);
    try std.testing.expect(req.response_complete);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*item| item.body.deinit();
        out.deinit(allocator);
    }
    try driver.drainReady(compat_time.monotonicNs(), allocator, &out);
    try std.testing.expectEqual(1, out.items.len);
    try std.testing.expectEqual(801, out.items[0].token);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, out.items[0].body.slice());
    try std.testing.expectEqual(0, driver.requests.count);
}

test "outbound DoH1: ready connection exposes one HTTP transaction slot" {
    const allocator = std.testing.allocator;
    const driver = try doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh1,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();
    try std.testing.expect(!driver.asDriver().metrics().multiplexed_connection_ready);
    driver.client.phase = .active;
    driver.client.connected = true;
    driver.client.last_used_ns = compat_time.monotonicNs();
    const snapshot = driver.asDriver().metrics();
    try std.testing.expect(snapshot.multiplexed_connection_active);
    try std.testing.expect(snapshot.multiplexed_connection_ready);
    try std.testing.expect(snapshot.multiplexed_peer_capacity_known);
    try std.testing.expectEqual(@as(usize, 1), snapshot.multiplexed_peer_stream_capacity);
}

test "outbound DoH2: TLS write waiting for read suppresses queued output interest" {
    const allocator = std.testing.allocator;
    const pair = try @import("../../../support/core/tcp_pair.zig").TcpPair.init();
    defer pair.deinit();
    var client = try doh2_client.DohClient.init(std.testing.io, allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer client.deinit();
    client.tls_session = try tls_context.TLSSession.init(&client.tls_ctx.?, pair.local, "localhost");
    client.phase = .active;
    client.connected = true;
    try client.pending_send.appendSlice(allocator, "pending HTTP frames");
    client.pending_io_wait = .read;
    // A normal TLS read waiting for data must not suppress new requests.
    try std.testing.expect(client.pollFd().?.interest.write);
    client.pending_write_wait = .read;
    try std.testing.expect(client.pollFd().?.interest.read);
    try std.testing.expect(!client.pollFd().?.interest.write);
    client.pending_write_wait = .write;
    try std.testing.expect(client.pollFd().?.interest.write);
    // A TLS read needing write remains independently serviceable.
    client.pending_write_wait = .read;
    client.pending_io_wait = .write;
    try std.testing.expect(client.pollFd().?.interest.write);
}

test "outbound DoH2: active stream is not an idle connection" {
    var client = try doh2_client.DohClient.init(std.testing.io, std.testing.allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer client.deinit();
    const handle = try client.submitAsync(&.{ 0x12, 0x34 }, std.math.maxInt(u64));
    client.active_streams.push(handle);
    while (client.pending_streams.pop() != null) {}
    client.connected = true;
    client.last_used_ns = 0;
    try std.testing.expect(!client.idleExpiredForMetrics());
    // Pending work also retains the connection; only an empty client is idle.
    _ = client.active_streams.pop();
    client.pending_streams.push(handle);
    try std.testing.expect(!client.idleExpiredForMetrics());
    _ = client.pending_streams.pop();
    defer client.pending_streams.push(handle);
    try std.testing.expect(client.idleExpiredForMetrics());
}

test "outbound.dns_client driver: owned submit errors and borrowed drivers retain source storage" {
    const allocator = std.testing.allocator;
    const bytes = try allocator.dupe(u8, &.{0x12});
    defer allocator.free(bytes);
    var request: async_driver.OwnedQueryRequest = .{
        .token = 111,
        .request_id = "REQOWNER".*,
        .dns_query = bytes,
        .deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s,
    };
    var borrowed = NegotiationFallbackDriver{};
    try borrowed.asDriver().submitOwned(&request, allocator);
    try std.testing.expectEqual(bytes.ptr, request.dns_query.ptr);
    try std.testing.expectEqualSlices(u8, bytes, request.dns_query);

    const udp = try udp_driver.UdpAsyncDriver.init(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer udp.asDriver().deinit();
    try std.testing.expectError(error.InvalidDnsPacket, udp.asDriver().submitOwned(&request, allocator));
    try std.testing.expectEqual(bytes.ptr, request.dns_query.ptr);
    try std.testing.expectEqualSlices(u8, bytes, request.dns_query);
}

test "outbound.dns_client driver: owned framing allocation failure preserves request" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    const tcp = try tcp_client.TcpAsyncDriver.init(allocator, .{
        .protocol = .tcp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });
    defer tcp.asDriver().deinit();
    const bytes = try allocator.dupe(u8, &.{ 0x12, 0x34 });
    defer allocator.free(bytes);
    var request: async_driver.OwnedQueryRequest = .{
        .token = 112,
        .request_id = "REQALLOC".*,
        .dns_query = bytes,
        .deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s,
    };
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try std.testing.expectError(error.OutOfMemory, tcp.asDriver().submitOwned(&request, allocator));
    try std.testing.expectEqual(bytes.ptr, request.dns_query.ptr);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, request.dns_query);
    try std.testing.expectEqual(@as(usize, 0), tcp.requests.pending.len);
}

test "outbound TCP and DoT: idle sockets retain terminal interest and close on peer EOF" {
    const compat = @import("wizdns").platform.compat;
    const pair_mod = @import("../../../support/core/tcp_pair.zig");
    const allocator = std.testing.allocator;
    inline for (.{ tcp_client.TcpAsyncDriver, dot_client.DotAsyncDriver }) |Driver| {
        const is_tls = Driver == dot_client.DotAsyncDriver;
        const driver = try Driver.init(allocator, .{
            .protocol = if (is_tls) .dot else .tcp,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = if (is_tls) 853 else 53,
            .tls_config = if (is_tls) tlsConfig() else null,
        });
        defer driver.asDriver().deinit();
        const pair = try pair_mod.TcpPair.init();
        var peer_open = true;
        defer if (peer_open) compat.socket.close(pair.peer);
        driver.socket_fd = pair.local;
        driver.last_used_ns = compat_time.monotonicNs();
        if (is_tls) {
            driver.tls_session = try tls_context.TLSSession.init(&driver.tls_ctx.?, pair.local, "localhost");
            driver.phase = .active;
        } else {
            driver.connected = true;
        }
        const interest = driver.asDriver().pollFd() orelse return error.MissingTerminalWatch;
        try std.testing.expectEqual(pair.local, interest.fd);
        try std.testing.expect(!interest.interest.read and !interest.interest.write);
        compat.socket.close(pair.peer);
        peer_open = false;
        // The peer close reaches the local socket through the transport, not synchronously.
        try compat.net.waitReadable(pair.local, 1000);
        // Peer EOF must converge without waiting for another DNS submission.
        var out = std.ArrayList(async_driver.QueryResponse).empty;
        defer out.deinit(allocator);
        try driver.asDriver().onEvent(compat_time.monotonicNs(), .{ .terminal = true }, allocator, &out);
        try std.testing.expect(driver.socket_fd == null);
        try std.testing.expect(driver.asDriver().pollFd() == null);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
    }
}

fn initQuicLoopbackConnection(client: anytype) !@import("wizdns").platform.compat.socket.socket_t {
    const compat = @import("wizdns").platform.compat;
    var addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const peer = try compat.socket.socketNonBlockingCloseOnExec(addr.family(), compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    errdefer compat.socket.close(peer);
    try compat.socket.bind(peer, addr.sockaddrConst(), addr.getOsSockLen());
    try compat.socket.getsockname(peer, addr.sockaddrMut(), &addr.len);
    client.address = addr;
    const Connection = @typeInfo(@TypeOf(client.conn.?)).pointer.child;
    client.conn = try Connection.init(client, client.allocator, client.ssl_ctx, addr, client.config.tls_config, null, null, client.config.timeout_ms);
    client.last_used_ns = compat_time.monotonicNs();
    return peer;
}

test "DoQ and DoH3 idle grace retains socket and protocol deadline and retires abandoned handshake" {
    const allocator = std.testing.allocator;
    inline for (.{ doq_driver.DoqAsyncDriver, doh3_driver.Doh3AsyncDriver }) |Driver| {
        const driver = try Driver.init(std.testing.io, allocator, .{
            .protocol = if (Driver == doq_driver.DoqAsyncDriver) .doq else .doh3,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = tlsConfig(),
        });
        defer driver.asDriver().deinit();
        const peer = try initQuicLoopbackConnection(&driver.client);
        defer @import("wizdns").platform.compat.socket.close(peer);
        const watch = driver.asDriver().pollFd() orelse return error.MissingIdleWatch;
        try std.testing.expect(watch.interest.read and !watch.interest.write);
        try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
        const connection = driver.client.conn.?;
        connection.handshake_deadline_ns = 0;
        try std.testing.expectEqual(@as(u64, 0), driver.asDriver().nextDeadlineNs().?);
        var out: std.ArrayList(async_driver.QueryResponse) = .empty;
        defer out.deinit(allocator);
        try driver.asDriver().onTimeout(compat_time.monotonicNs(), allocator, &out);
        try std.testing.expect(driver.client.conn == null);
        try std.testing.expect(driver.asDriver().pollFd() == null);
        try std.testing.expect(driver.asDriver().nextDeadlineNs() == null);
        try driver.asDriver().onEvent(compat_time.monotonicNs(), .{}, allocator, &out);
        try std.testing.expect(driver.client.conn == null);
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
    }
}

const BlockedQuicSender = struct {
    attempts: usize = 0,
    received: [32]u8 = undefined,
    received_len: usize = 0,

    pub fn sendPayloadNoWait(self: *@This(), packet: []const u8) !void {
        self.attempts += 1;
        switch (self.attempts) {
            1 => return error.Interrupted,
            2, 3 => return error.WouldBlock,
            4 => return error.NetworkUnreachable,
            else => {},
        }
        @memcpy(self.received[0..packet.len], packet);
        self.received_len = packet.len;
    }
};

test "DoQ and DoH3 retain blocked datagrams and expose write interest until flushed" {
    const compat = @import("wizdns").platform.compat;
    const channel_io = test_clients.quic_udp_channel;
    const allocator = std.testing.allocator;
    inline for (.{ doq_driver.DoqAsyncDriver, doh3_driver.Doh3AsyncDriver }) |Driver| {
        const driver = try Driver.init(std.testing.io, allocator, .{
            .protocol = if (Driver == doq_driver.DoqAsyncDriver) .doq else .doh3,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = tlsConfig(),
        });
        defer driver.asDriver().deinit();
        const peer = try initQuicLoopbackConnection(&driver.client);
        defer compat.socket.close(peer);
        const connection = driver.client.conn.?;
        const native = if (Driver == doq_driver.DoqAsyncDriver) connection.conn.? else connection.ngtcp2_conn.?;
        var channel = struct {
            socket: compat.socket.socket_t,
            proxy_assoc: ?BlockedQuicSender = .{},
            pending_packet: channel_io.PendingPacket = .{},
            io_turn: channel_io.IoTurn = .{},
        }{ .socket = connection.socket };
        var packet = "retained QUIC packet".*;
        try std.testing.expect(!try channel_io.sendPacket(&channel, native, &packet, compat_time.monotonicNs()));
        @memset(&packet, 0);
        try std.testing.expectEqualStrings("retained QUIC packet", channel.pending_packet.bytes[0..channel.pending_packet.len]);
        try std.testing.expect(!try channel_io.flushBlockedPacket(&channel, native));
        try std.testing.expectEqual(@as(usize, 2), channel.proxy_assoc.?.attempts);
        _ = channel.io_turn.begin();
        try std.testing.expect(!try channel_io.flushBlockedPacket(&channel, native));
        _ = channel.io_turn.begin();
        try std.testing.expectError(error.NetworkUnreachable, channel_io.flushBlockedPacket(&channel, native));
        try std.testing.expectEqualStrings("retained QUIC packet", channel.pending_packet.bytes[0..channel.pending_packet.len]);
        connection.pending_packet = channel.pending_packet;
        try std.testing.expect(driver.asDriver().pollFd().?.interest.write);
        try std.testing.expect(try channel_io.flushBlockedPacket(connection, native));
        try std.testing.expect(!driver.asDriver().pollFd().?.interest.write);
        var received: [64]u8 = undefined;
        try compat.net.waitReadable(peer, 1000);
        const n = try compat.net.recv(peer, &received, 0);
        try std.testing.expectEqualStrings("retained QUIC packet", received[0..n]);
        try std.testing.expect(try channel_io.flushBlockedPacket(connection, native));
        try std.testing.expectError(error.WouldBlock, compat.net.recv(peer, &received, 0));
        try std.testing.expect(try channel_io.flushBlockedPacket(&channel, native));
        try std.testing.expectEqualStrings("retained QUIC packet", channel.proxy_assoc.?.received[0..channel.proxy_assoc.?.received_len]);
        try std.testing.expectEqual(@as(usize, 0), channel.pending_packet.len);
    }
}

test "DoQ empty writable dispatch leaves no borrowed scan entries" {
    const allocator = std.testing.allocator;
    const driver = try doq_driver.DoqAsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();
    const peer = try initQuicLoopbackConnection(&driver.client);
    defer @import("wizdns").platform.compat.socket.close(peer);
    // No protocol stream exists; writable dispatch has no stream snapshot to borrow.
    driver.client.conn.?.handshake_complete = true;
    try std.testing.expect(driver.client.writable_streams.list.first == null);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try driver.asDriver().onEvent(compat_time.monotonicNs(), .{ .readable = false, .writable = true }, allocator, &out);
    try std.testing.expect(driver.client.writable_streams.list.first == null);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "outbound DoH: handshake snapshots preserve sockets and exact TLS wait direction" {
    const allocator = std.testing.allocator;
    inline for (.{ .{ doh1_driver.Doh1AsyncDriver, .doh1 }, .{ doh2_driver.DohAsyncDriver, .doh2 } }) |entry| {
        const pair = try @import("../../../support/core/tcp_pair.zig").TcpPair.init();
        defer pair.deinit();
        const driver = try entry[0].init(std.testing.io, allocator, .{
            .protocol = entry[1],
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = tlsConfig(),
        });
        defer driver.asDriver().deinit();
        driver.client.socket_fd = pair.local;
        defer driver.client.socket_fd = null;
        driver.client.phase = .handshaking;
        inline for (.{ .none, .read, .write }) |wait| {
            driver.client.pending_io_wait = wait;
            const watch = driver.asDriver().pollFd() orelse return error.MissingHandshakeWatch;
            try std.testing.expectEqual(pair.local, watch.fd);
            try std.testing.expectEqual(wait == .read, watch.interest.read);
            try std.testing.expectEqual(wait == .write, watch.interest.write);
            try std.testing.expectEqual(wait, driver.client.pending_io_wait);
            try std.testing.expect(driver.client.phase == .handshaking);
        }
    }
}

test "outbound DoT: handshake snapshots retain empty and independent TLS directions" {
    const allocator = std.testing.allocator;
    const pair = try @import("../../../support/core/tcp_pair.zig").TcpPair.init();
    defer pair.deinit();
    const driver = try dot_client.DotAsyncDriver.init(allocator, .{
        .protocol = .dot,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 853,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();
    driver.socket_fd = pair.local;
    defer driver.socket_fd = null;
    driver.phase = .handshaking;
    for ([_]bool{ false, true }) |read| {
        for ([_]bool{ false, true }) |write| {
            driver.handshake_interest = .{ .read = read, .write = write };
            const watch = driver.asDriver().pollFd() orelse return error.MissingHandshakeWatch;
            try std.testing.expectEqual(pair.local, watch.fd);
            try std.testing.expectEqual(read, watch.interest.read);
            try std.testing.expectEqual(write, watch.interest.write);
            try std.testing.expect(driver.phase == .handshaking);
        }
    }
}

test "DoQ and DoH3 share output budget and retry retained output on the next owner turn" {
    const compat = @import("wizdns").platform.compat;
    const channel_io = test_clients.quic_udp_channel;
    inline for (.{ doq_driver.DoqAsyncDriver, doh3_driver.Doh3AsyncDriver }) |Driver| {
        const driver = try Driver.init(std.testing.io, std.testing.allocator, .{
            .protocol = if (Driver == doq_driver.DoqAsyncDriver) .doq else .doh3,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = tlsConfig(),
        });
        defer driver.asDriver().deinit();
        const peer = try initQuicLoopbackConnection(&driver.client);
        defer compat.socket.close(peer);
        const conn = driver.client.conn.?;
        const native = if (Driver == doq_driver.DoqAsyncDriver) conn.conn.? else conn.ngtcp2_conn.?;
        var received: [64]u8 = undefined;
        for (0..channel_io.IoTurn.SEND_PACKET_BUDGET) |_| {
            try std.testing.expect(conn.io_turn.canSend());
            try std.testing.expect(try channel_io.sendPacket(conn, native, "packet", compat_time.monotonicNs()));
            try compat.net.waitReadable(peer, 1000);
            const n = try compat.net.recv(peer, &received, 0);
            try std.testing.expectEqualStrings("packet", received[0..n]);
        }
        try std.testing.expect(!conn.io_turn.canSend());
        try std.testing.expect(driver.asDriver().hasWork());
        @memcpy(conn.pending_packet.bytes[0..4], "held");
        conn.pending_packet.len = 4;
        try std.testing.expect(!try channel_io.flushBlockedPacket(conn, native));
        try std.testing.expectError(error.WouldBlock, compat.net.recv(peer, &received, 0));
        try std.testing.expect(!conn.io_turn.needsTurn(true));
        try std.testing.expect(driver.asDriver().pollFd().?.interest.write);
        try std.testing.expect(conn.io_turn.begin());
        try std.testing.expect(try channel_io.flushBlockedPacket(conn, native));
        try std.testing.expectEqual(channel_io.IoTurn.SEND_PACKET_BUDGET - 1, conn.io_turn.remaining);
        try compat.net.waitReadable(peer, 1000);
        const n = try compat.net.recv(peer, &received, 0);
        try std.testing.expectEqualStrings("held", received[0..n]);
        try std.testing.expect(!conn.io_turn.needsTurn(false));
    }
}

test "DoQ and DoH3 receive budget resumes without a new readiness event then sleeps" {
    const compat = @import("wizdns").platform.compat;
    inline for (.{ doq_driver.DoqAsyncDriver, doh3_driver.Doh3AsyncDriver }) |Driver| {
        const driver = try Driver.init(std.testing.io, std.testing.allocator, .{
            .protocol = if (Driver == doq_driver.DoqAsyncDriver) .doq else .doh3,
            .request_capacity = 8,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = tlsConfig(),
        });
        defer driver.asDriver().deinit();
        const peer = try initQuicLoopbackConnection(&driver.client);
        defer compat.socket.close(peer);
        const conn = driver.client.conn.?;
        conn.handshake_complete = true;
        if (Driver == doh3_driver.Doh3AsyncDriver) conn.http3_ready = true;
        var local = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try compat.socket.getsockname(conn.socket, local.sockaddrMut(), &local.len);
        // Exercise the budget boundary without assuming UDP delivery forms one full batch.
        try std.testing.expect(!conn.io_turn.canReceive(test_clients.quic_udp_channel.IoTurn.RECV_PACKET_BUDGET));
        _ = try compat.net.sendto(peer, "", 0, local.sockaddrConst(), local.getOsSockLen());
        try compat.net.waitReadable(conn.socket, 1000);
        var out: std.ArrayList(async_driver.QueryResponse) = .empty;
        defer out.deinit(std.testing.allocator);
        const now = compat_time.monotonicNs();
        try std.testing.expect(driver.asDriver().hasWork());
        try driver.asDriver().onEvent(now, .{}, std.testing.allocator, &out);
        try std.testing.expect(!conn.io_turn.read_pending);
        try std.testing.expect(!driver.asDriver().hasWork());
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        var byte: [1]u8 = undefined;
        try std.testing.expectError(error.WouldBlock, compat.net.recv(conn.socket, &byte, 0));
    }
}

test "DoH auto forwards inner continuation without replacing protocol deadline" {
    const allocator = std.testing.allocator;
    const driver = try doh_auto_driver.DohAutoAsyncDriver.init(std.testing.io, allocator, .{
        .request_capacity = 4,
        .protocol = .doh,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .server_name = "dns.example", .alpn_protocols = &.{ "h3", "h2" } },
    });
    defer driver.asDriver().deinit();
    try std.testing.expect(!driver.asDriver().hasWork());
    const prepared = driver.candidates[0].driver.?;
    const h3: *doh3_driver.Doh3AsyncDriver = @ptrCast(@alignCast(prepared.ptr));
    driver.inner = prepared;
    const peer = try initQuicLoopbackConnection(&h3.client);
    defer @import("wizdns").platform.compat.socket.close(peer);
    const conn = h3.client.conn.?;
    const deadline = driver.asDriver().nextDeadlineNs();
    conn.io_turn.read_pending = true;
    try std.testing.expect(driver.asDriver().hasWork());
    try std.testing.expectEqual(deadline, driver.asDriver().nextDeadlineNs());
    conn.io_turn.read_pending = false;
    conn.io_turn.send_pending = true;
    try std.testing.expect(driver.asDriver().hasWork());
    conn.pending_packet.bytes[0] = 1;
    conn.pending_packet.len = 1;
    try std.testing.expect(!driver.asDriver().hasWork());
    try std.testing.expect(driver.asDriver().pollFd().?.interest.write);
    conn.io_turn.read_pending = true;
    try std.testing.expect(driver.asDriver().hasWork());
}

test "DoH1 driver owns pending and active request deadlines" {
    const allocator = std.testing.allocator;
    var storage = try async_request_tracker.Records(async_request_tracker.Record).Storage.init(allocator, 3);
    defer storage.deinit();
    const objects = try test_clients.request_objects.Storage.create(allocator, 3);
    defer objects.destroy();
    const driver = try doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh1,
        .request_storage = &storage,
        .request_objects = objects,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = tlsConfig(),
    });
    defer driver.asDriver().deinit();
    const api = driver.asDriver();
    try api.submit(makeQueryRequest(1, 300), allocator);
    try api.submit(makeQueryRequest(2, 100), allocator);
    try api.submit(makeQueryRequest(3, 200), allocator);
    try std.testing.expectEqual(@as(?u64, 100), api.nextDeadlineNs());
    // Moving between client queues does not change the driver's deadline owner.
    driver.client.active_request = driver.client.pending_requests.head.?;
    _ = driver.client.pending_requests.pop();
    try std.testing.expectEqual(@as(?u64, 100), api.nextDeadlineNs());
    api.cancel(2);
    try std.testing.expectEqual(@as(?u64, 200), api.nextDeadlineNs());
    api.cancel(3);
    try std.testing.expectEqual(@as(?u64, 300), api.nextDeadlineNs());
    api.cancel(1);
    try std.testing.expectEqual(@as(?u64, null), api.nextDeadlineNs());
}

test "DoQ writable stream closure queues its terminal change before the next I/O event" {
    const a = std.testing.allocator;
    const driver = try doq_driver.DoqAsyncDriver.init(std.testing.io, a, .{ .protocol = .doq, .address = "127.0.0.1", .port = 853, .tls_config = tlsConfig(), .request_capacity = 2 });
    defer driver.asDriver().deinit();
    const peer = try initQuicLoopbackConnection(&driver.client);
    defer @import("wizdns").platform.compat.socket.close(peer);
    const ctx = try driver.client.objects.acquire(.doq);
    driver.client.leased_streams += 1;
    try ctx.prepare(&.{ 0x12, 0x34 }, std.math.maxInt(u64));
    ctx.token = 1;
    ctx.stream_id = 0;
    ctx.active = true;
    driver.client.active_streams.push(ctx);
    driver.client.markStreamWritePending(ctx);
    const record = try driver.requests.reserve();
    async_request_tracker.registerReserved(driver, record, .{ .token = 1, .handle = ctx });
    var snapshot = driver.client.writable_streams.snapshot();
    defer snapshot.clear();
    // No matching native stream exists, so ngtcp2 returns STREAM_NOT_FOUND from its real write path.
    try test_clients.doq_write_queue.send(&driver.client, driver.client.conn.?, &snapshot);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
    try std.testing.expect(ctx.change_queued);
    try std.testing.expect(!ctx.write_pending);
    try std.testing.expect(ctx.send_next == null);
    try std.testing.expect(driver.client.writable_streams.list.first == null);
    _ = try test_clients.doq_stream_flow.Handler(@TypeOf(driver.client)).processChangedStreams(&driver.client);
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    try driver.drainReady(0, a, &out);
    try std.testing.expectEqual(1, out.items.len);
    try std.testing.expectEqual(1, out.items[0].token);
    try std.testing.expectEqual(error.ConnectionClosed, out.items[0].err.?);
    try std.testing.expectEqual(0, driver.requests.count);
    try std.testing.expectEqual(0, driver.client.objects.used);
}
