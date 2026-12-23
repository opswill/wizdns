// DNS-over-QUIC client connection and stream orchestration.

const std = @import("std");
const write_queue = @import("write_queue.zig");
const intrusive_list = @import("../../../runtime/intrusive_list.zig");
const ready_queue = @import("../ready_queue.zig");
const request_objects = @import("../request_objects.zig");
const quic_udp_channel = @import("../quic/udp_channel.zig");
const quic_tls = @import("../quic/tls.zig");
const async_driver = @import("../async_driver.zig");
const protocol = @import("../protocol.zig");
const doq_connection = @import("connection.zig");
const doq_stream = @import("stream.zig");
const doq_stream_flow = @import("stream_flow.zig");
const quic_stream_state = @import("../quic/stream_state.zig");
const quic_metrics = @import("../quic/metrics.zig");
const quic_client_connection = @import("../quic/client_connection.zig");
const tls_resumption = @import("../tls_resumption.zig");
const logger = @import("../../../observability/logger.zig");
const quic_runtime = @import("../../../transport/quic/runtime.zig");
const socks5 = @import("../../../transport/socks5/mod.zig");
const ClientSessionCache = @import("../../../transport/tls/context.zig").ClientSessionCache;
const alpn = @import("../../../wire/mod.zig").alpn;

const SCOPE = "outbound.dns_client.doq";
const ngtcp2 = @import("../../../platform/mod.zig").bindings.quic;
const boringssl = @import("../../../platform/mod.zig").bindings.ssl;
const platform = @import("../../../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const compat_time = platform.compat.time;

// DoQ response handling has no HTTP layer, so a small packet batch before yielding balances throughput and latency.
const READY_YIELD_PACKET_BUDGET: usize = 16;

pub const DoqClient = struct {
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
    address: dns_resolve.Address,
    proxy_address: ?dns_resolve.Address = null,
    ssl_ctx: *boringssl.SSL_CTX,
    conn: ?*QuicConnection = null,
    tls_session_cache: ClientSessionCache = .{},
    last_used_ns: u64 = 0,
    pending_streams: intrusive_list.List(StreamContext, "pending_link") = .{},
    active_streams: intrusive_list.List(StreamContext, "active_link") = .{},
    ready_streams: ready_queue.Queue(StreamContext) = .{},
    objects: *request_objects.Storage,
    owns_objects: bool,
    leased_streams: usize = 0,
    writable_streams: write_queue.Queue = .{},
    schedule: @import("../stream_schedule.zig").Schedule(StreamContext) = .{},

    const Self = @This();
    const StreamContext = doq_stream.StreamContext;

    const QuicConnection = doq_connection.Connection(Self, StreamContext);

    pub const AsyncHandle = StreamContext;
    pub const AsyncPollResult = union(enum) {
        ready: []u8,
        failed: anyerror,
    };
    pub const ReadyResult = struct {
        token: async_driver.QueryToken,
        result: AsyncPollResult,
    };
    const StreamState = quic_stream_state.Handler(.doq, struct {
        pub const StreamContext = doq_stream.StreamContext;
        pub const AsyncPollResult = DoqClient.AsyncPollResult;
        pub const ReadyResult = DoqClient.ReadyResult;
    });
    const StreamFlow = doq_stream_flow.Handler(Self);

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !Self {
        _ = io;
        if (config.request_objects == null and config.request_capacity == 0) return error.InvalidCapacity;
        const addr = try dns_resolve.resolveAddressBlocking(config.address, config.port);
        const proxy_addr = if (config.proxy) |proxy| try socks5.resolveProxyAddress(allocator, proxy) else null;
        const ssl_ctx = try quic_tls.initClientSslCtx(allocator, config.tls_config, alpn.DOQ_TLS_WIRE_LIST);
        errdefer boringssl.SSL_CTX_free(ssl_ctx);

        const objects = config.request_objects orelse try request_objects.Storage.create(allocator, config.request_capacity);
        return Self{
            .allocator = allocator,
            .config = config,
            .objects = objects,
            .owns_objects = config.request_objects == null,
            .address = addr,
            .proxy_address = proxy_addr,
            .ssl_ctx = ssl_ctx,
        };
    }

    pub fn deinit(self: *Self) void {
        self.closeConnection();
        ClientSessionCache.detach(self.ssl_ctx);
        boringssl.SSL_CTX_free(self.ssl_ctx);
        self.tls_session_cache.deinit();
        StreamState.discardOutstanding(self);
        if (self.owns_objects) self.objects.destroy();
    }

    fn closeConnection(self: *Self) void {
        quic_client_connection.closeConnection(self);
    }

    pub fn idleExpiredForMetrics(self: *Self) bool {
        return quic_client_connection.idleExpired(self, compat_time.monotonicNs());
    }

    pub fn closeIdleConnectionIfQuiescent(self: *Self, now_ns: u64) bool {
        return quic_client_connection.closeIdleConnectionIfQuiescent(self, now_ns);
    }

    pub fn discardCachedTlsSessionAfterFailure(self: *Self, err: anyerror) void {
        if (!tls_resumption.shouldDiscardAfterHandshakeFailure(err)) return;
        self.tls_session_cache.deinit();
    }

    pub fn quiescentCloseDeadlineNs(self: *Self) ?u64 {
        return quic_client_connection.quiescentCloseDeadlineNs(self);
    }

    fn ensureConnected(self: *Self, now_ns: u64) !void {
        return quic_client_connection.ensureConnected(QuicConnection, self, now_ns);
    }

    pub fn submitAsync(self: *Self, dns_query: []const u8, deadline_ns: u64) !*AsyncHandle {
        if (dns_query.len < 2) return error.InvalidDnsPacket;

        const stream_ctx = try StreamState.acquire(self);
        errdefer StreamState.release(self, stream_ctx);
        try stream_ctx.prepare(dns_query, deadline_ns);

        try self.ensureConnected(compat_time.monotonicNs());
        self.pending_streams.push(stream_ctx);
        self.schedule.add(stream_ctx);
        return stream_ctx;
    }

    pub fn noteStreamChanged(self: *Self, ctx: *StreamContext) void {
        if (ctx.active) self.schedule.mark(ctx);
    }

    pub fn cancelAsync(self: *Self, handle: *AsyncHandle) void {
        if (handle.reaped) return;
        handle.canceled = true;
        self.schedule.remove(handle);
        if (!handle.active) {
            self.pending_streams.remove(handle);
            handle.failed = error.Timeout;
            StreamState.markReady(self, handle);
        } else self.schedule.mark(handle);
    }

    pub fn takeReadyResult(self: *Self, allocator: std.mem.Allocator) !?ReadyResult {
        return StreamState.takeReadyResult(self, allocator);
    }

    pub fn metricsSnapshot(self: *Self) async_driver.DriverMetricsSnapshot {
        const conn = self.conn orelse return .{};
        const active_streams = self.pending_streams.len + self.active_streams.len;
        if (!conn.handshake_complete) return quic_metrics.handshakePending(active_streams);
        return quic_metrics.withPeerCapacity(active_streams, true, ngtcp2.conn_get_streams_bidi_left(conn.conn.?));
    }

    pub fn readyCount(self: *const Self) usize {
        return self.ready_streams.len;
    }

    pub fn markStreamReady(self: *Self, ctx: *StreamContext) void {
        StreamState.markReady(self, ctx);
    }

    pub fn hasWork(self: *Self) bool {
        if (self.ready_streams.len != 0) return true;
        const conn = self.conn orelse return false;
        if (conn.proxy_assoc) |assoc| if (assoc.setup != null) return false;
        return conn.io_turn.needsTurn(conn.pending_packet.len != 0);
    }

    pub fn nextDeadlineNs(self: *Self) ?u64 {
        const deadline = self.schedule.nextDeadline();
        const conn = self.conn orelse return deadline;
        return quic_client_connection.nextDeadlineNs(conn, conn.conn.?, deadline);
    }

    pub fn pollFd(self: *Self) ?async_driver.DriverFd {
        const conn = self.conn orelse return null;
        return quic_client_connection.pollFd(conn, self.writable_streams.list.first != null);
    }

    /// Owner turn time controls connection deadlines; packet I/O timestamps remain live.
    pub fn drive(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        self.schedule.expire(self, now_ns);
        self.driveStreams(now_ns, readable, writable) catch |err| {
            self.closeConnection();
            logger.warn(SCOPE, "DoQ 连接错误，所有流已取消: upstream={s}:{d} error={s}", .{ self.config.address, self.config.port, @errorName(err) });
            StreamState.failAll(self, err);
            return err;
        };
    }

    fn driveStreams(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        const has_work = self.pending_streams.len != 0 or self.active_streams.len != 0;
        if (!has_work and self.conn == null) return;

        if (has_work) try self.ensureConnected(now_ns);

        const resume_send = self.conn.?.io_turn.begin();
        try StreamFlow.submitPendingStreams(self);

        // Stream cancellation still leaves QUIC control frames to flush.
        const canceled_any = try StreamFlow.processChangedStreams(self);
        if (self.pending_streams.len == 0 and self.active_streams.len == 0 and !self.conn.?.handshake_complete) {
            self.closeConnection();
            return;
        }

        try self.driveConnectionOnce(now_ns, readable, writable or canceled_any or resume_send);
        try StreamFlow.submitPendingStreams(self);
        _ = try StreamFlow.processChangedStreams(self);
    }

    pub fn releaseRetainedStream(self: *Self, ctx: *StreamContext) void {
        StreamState.release(self, ctx);
    }

    pub fn markStreamWritePending(self: *Self, ctx: *StreamContext) void {
        StreamState.markWritePending(self, ctx);
    }

    pub fn clearStreamWritePending(self: *Self, ctx: *StreamContext) void {
        StreamState.clearWritePending(self, ctx);
    }

    pub fn detachStreamUserData(self: *Self, stream_id: i64) void {
        if (stream_id < 0) return;
        const conn = self.conn orelse return;
        _ = ngtcp2.conn_set_stream_user_data(conn.conn.?, stream_id, null);
    }

    fn driveConnectionOnce(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        const qconn = self.conn orelse return error.ProtocolHandlerNotInitialized;
        if (qconn.proxy_assoc) |*assoc| {
            const was_pending = assoc.setup != null;
            if (!try assoc.driveSetup(now_ns, readable, writable)) {
                if (now_ns >= qconn.handshake_deadline_ns) return error.HandshakeTimeout;
                return;
            }
            try assoc.checkControl();
            if (was_pending) try quic_udp_channel.flushPendingPackets(qconn, qconn.conn.?);
        }

        // Process expiry before writing retransmissions or probes.
        // UINT64_MAX means no active timer.
        const now_ts = ngtcp2.timestamp();
        const expiry_ts = ngtcp2.c.ngtcp2_conn_get_expiry2(qconn.conn.?);
        const expired = expiry_ts != std.math.maxInt(u64) and expiry_ts <= now_ts;
        if (expired) {
            quic_runtime.checkClientExpiryResult(ngtcp2.c.ngtcp2_conn_handle_expiry(qconn.conn.?, now_ts)) catch |err| return qconn.callback_error orelse err;
        }

        if (writable and qconn.handshake_complete and try quic_udp_channel.flushBlockedPacket(qconn, qconn.conn.?)) {
            var sending = self.writable_streams.snapshot();
            defer sending.clear();
            try write_queue.send(self, qconn, &sending);
        }

        if (writable or !readable or expired) {
            try quic_udp_channel.flushPendingPackets(qconn, qconn.conn.?);
        }
        var recv_packets: usize = 0;
        while (qconn.io_turn.canReceive(recv_packets)) : (recv_packets += 1) {
            const received = quic_udp_channel.recvPacket(qconn, &qconn.recv_buf) catch |err| {
                if (err == error.Interrupted) continue;
                if (err == error.WouldBlock) {
                    try self.completeHandshakeIfReady(qconn);
                    if (!qconn.handshake_complete and now_ns >= qconn.handshake_deadline_ns) {
                        return error.HandshakeTimeout;
                    }
                    return;
                }
                return err;
            };

            const nread = received orelse continue;
            if (nread == 0) continue;

            var path = qconn.path_storage.path;
            var pi: ngtcp2.PacketInfo = undefined;
            @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);

            const ts = ngtcp2.timestamp();
            const rv = ngtcp2.conn_read_pkt(qconn.conn.?, &path, &pi, &qconn.recv_buf, nread, ts);
            const accepted = quic_runtime.checkClientReadResult(rv) catch |err| return qconn.callback_error orelse err;
            if (!accepted) continue;
            self.last_used_ns = compat_time.monotonicNs();

            try quic_udp_channel.flushPendingPackets(qconn, qconn.conn.?);
            try self.completeHandshakeIfReady(qconn);
            if (!qconn.handshake_complete and now_ns >= qconn.handshake_deadline_ns) {
                return error.HandshakeTimeout;
            }
            _ = try StreamFlow.processChangedStreams(self);

            // Bound reads so a busy socket cannot delay completed responses.
            if (self.readyCount() != 0 and recv_packets + 1 >= READY_YIELD_PACKET_BUDGET) {
                qconn.io_turn.read_pending = true;
                return;
            }
        }
    }

    fn completeHandshakeIfReady(self: *Self, qconn: *QuicConnection) !void {
        if (qconn.handshake_complete or !ngtcp2.conn_get_handshake_completed(qconn.conn.?)) return;

        qconn.handshake_complete = true;

        if (self.conn != qconn) return;

        self.last_used_ns = compat_time.monotonicNs();
        logger.debug(SCOPE, "DoQ QUIC 握手完成: upstream={s}:{d}", .{ self.config.address, self.config.port });
    }
};
