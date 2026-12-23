// DNS-over-HTTPS/3 client connection and stream orchestration.

const std = @import("std");
const intrusive_list = @import("../../../../runtime/intrusive_list.zig");
const ready_queue = @import("../../ready_queue.zig");
const request_objects = @import("../../request_objects.zig");
const HttpAuthority = @import("../../../../wire/http_authority.zig");
const packet = @import("../../../../wire/dns/mod.zig");
const quic_udp_channel = @import("../../quic/udp_channel.zig");
const quic_tls = @import("../../quic/tls.zig");
const async_driver = @import("../../async_driver.zig");
const protocol = @import("../../protocol.zig");
const ngtcp2 = @import("../../../../platform/mod.zig").bindings.quic;
const nghttp3 = @import("../../../../platform/mod.zig").bindings.http3;
const boringssl = @import("../../../../platform/mod.zig").bindings.ssl;
const platform = @import("../../../../platform/mod.zig");
const socks5 = @import("../../../../transport/socks5/mod.zig");
const ClientSessionCache = @import("../../../../transport/tls/context.zig").ClientSessionCache;
const dns_resolve = platform.compat.dns_resolve;
const compat_time = platform.compat.time;
const logger = @import("../../../../observability/logger.zig");
const doh3_connection = @import("connection.zig");
const doh3_io = @import("io.zig");
const doh3_stream = @import("stream.zig");
const doh3_stream_flow = @import("stream_flow.zig");
const quic_stream_state = @import("../../quic/stream_state.zig");
const quic_client_connection = @import("../../quic/client_connection.zig");
const quic_metrics = @import("../../quic/metrics.zig");
const tls_resumption = @import("../../tls_resumption.zig");
const quic_runtime = @import("../../../../transport/quic/runtime.zig");

const SCOPE = "outbound.dns_client.doh3";
const READY_YIELD_PACKET_BUDGET: usize = 8;
const StreamContext = doh3_stream.StreamContext;

pub const Doh3Client = struct {
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
    address: dns_resolve.Address,
    proxy_address: ?dns_resolve.Address = null,
    ssl_ctx: *boringssl.SSL_CTX,
    path: []const u8,
    authority: []u8,
    conn: ?*Http3Connection = null,
    tls_session_cache: ClientSessionCache = .{},
    last_used_ns: u64 = 0,
    pending_streams: intrusive_list.List(StreamContext, "pending_link") = .{},
    active_streams: intrusive_list.List(StreamContext, "active_link") = .{},
    ready_streams: ready_queue.Queue(StreamContext) = .{},
    objects: *request_objects.Storage,
    owns_objects: bool,
    leased_streams: usize = 0,
    active_writable_streams: usize = 0,
    schedule: @import("../../stream_schedule.zig").Schedule(StreamContext) = .{},

    const Self = @This();

    pub const AsyncHandle = StreamContext;
    pub const AsyncPollResult = union(enum) {
        ready: []u8,
        failed: anyerror,
    };
    pub const ReadyResult = struct {
        token: async_driver.QueryToken,
        result: AsyncPollResult,
    };

    const Http3Connection = doh3_connection.Http3Connection(Self);
    const StreamState = quic_stream_state.Handler(.doh3, struct {
        pub const StreamContext = doh3_stream.StreamContext;
        pub const AsyncPollResult = Doh3Client.AsyncPollResult;
        pub const ReadyResult = Doh3Client.ReadyResult;
    });
    const StreamFlow = doh3_stream_flow.Handler(Self);

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !Self {
        _ = io;
        if (config.request_objects == null and config.request_capacity == 0) return error.InvalidCapacity;
        const addr = try dns_resolve.resolveAddressBlocking(config.address, config.port);
        const proxy_addr = if (config.proxy) |proxy| try socks5.resolveProxyAddress(allocator, proxy) else null;

        const host = if (config.tls_config) |tls| tls.server_name orelse config.address else config.address;
        const authority = try allocator.print("{f}", .{HttpAuthority{ .host = host, .port = config.port, .default_port = 443 }});
        errdefer allocator.free(authority);

        const ssl_ctx = try quic_tls.initClientSslCtx(allocator, config.tls_config, "\x02h3");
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
            .path = "/dns-query",
            .authority = authority,
        };
    }

    pub fn reset(self: *Self) void {
        self.closeConnection();
        StreamState.discardOutstanding(self);
        self.active_writable_streams = 0;
        self.last_used_ns = 0;
    }

    pub fn deinit(self: *Self) void {
        self.closeConnection();
        ClientSessionCache.detach(self.ssl_ctx);
        boringssl.SSL_CTX_free(self.ssl_ctx);
        self.tls_session_cache.deinit();
        StreamState.discardOutstanding(self);
        if (self.owns_objects) self.objects.destroy();
        self.allocator.free(self.authority);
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
        return quic_client_connection.ensureConnected(Http3Connection, self, now_ns);
    }

    pub fn submitAsync(self: *Self, dns_query: []const u8, deadline_ns: u64) !*AsyncHandle {
        if (dns_query.len < 2) return error.InvalidDnsQuery;
        const original_id = try packet.transaction_id.read(dns_query);

        const stream_ctx = try StreamState.acquire(self);
        errdefer StreamState.release(self, stream_ctx);
        try stream_ctx.prepare(self.authority, self.path, dns_query, original_id, deadline_ns);

        return self.submitPreparedStream(stream_ctx);
    }

    /// Takes ownership of dns_query on success.
    pub fn submitOwnedAsync(self: *Self, dns_query: []u8, deadline_ns: u64) !*AsyncHandle {
        if (dns_query.len < 2) return error.InvalidDnsQuery;
        const original_id = try packet.transaction_id.read(dns_query);

        const stream_ctx = try StreamState.acquire(self);
        errdefer StreamState.release(self, stream_ctx);
        try self.ensureConnected(compat_time.monotonicNs());
        try stream_ctx.prepareOwned(self.authority, self.path, dns_query, original_id, deadline_ns);

        self.pending_streams.push(stream_ctx);
        self.schedule.add(stream_ctx);
        return stream_ctx;
    }

    fn submitPreparedStream(self: *Self, stream_ctx: *StreamContext) !*AsyncHandle {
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
        return quic_metrics.withPeerCapacity(active_streams, conn.http3_ready, ngtcp2.conn_get_streams_bidi_left(conn.ngtcp2_conn.?));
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
        return quic_client_connection.nextDeadlineNs(conn, conn.ngtcp2_conn.?, deadline);
    }

    pub fn pollFd(self: *Self) ?async_driver.DriverFd {
        const conn = self.conn orelse return null;
        return quic_client_connection.pollFd(conn, self.active_writable_streams != 0);
    }

    /// Owner turn time controls connection deadlines; packet I/O timestamps remain live.
    pub fn drive(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        self.schedule.expire(self, now_ns);
        self.driveStreams(now_ns, readable, writable) catch |err| {
            self.closeConnection();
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

    // Late callbacks may outlive the stream pointer. Look up the active ID.
    pub fn findActiveStreamById(self: *Self, stream_id: i64) ?*StreamContext {
        return self.objects.getObject(.doh3, self, stream_id);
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
        _ = ngtcp2.conn_set_stream_user_data(conn.ngtcp2_conn.?, stream_id, null);
        if (conn.nghttp3_conn) |h3_conn| {
            _ = nghttp3.conn_set_stream_user_data(h3_conn, stream_id, null);
        }
    }

    pub fn noteStreamWriteFinished(self: *Self, h3conn: *Http3Connection, stream_id: i64) void {
        _ = h3conn;
        if (self.findActiveStreamById(stream_id)) |ctx| {
            self.clearStreamWritePending(ctx);
        }
    }

    fn driveConnectionOnce(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        const h3conn = self.conn orelse return error.ProtocolHandlerNotInitialized;
        if (h3conn.proxy_assoc) |*assoc| {
            const was_pending = assoc.setup != null;
            if (!try assoc.driveSetup(now_ns, readable, writable)) {
                if (now_ns >= h3conn.handshake_deadline_ns) return error.HandshakeTimeout;
                return;
            }
            try assoc.checkControl();
            if (was_pending) try quic_udp_channel.flushPendingPackets(h3conn, h3conn.ngtcp2_conn.?);
        }

        // Process expiry before writing retransmissions or probes.
        // UINT64_MAX means no active timer.
        const now_ts = ngtcp2.timestamp();
        const expiry_ts = ngtcp2.c.ngtcp2_conn_get_expiry2(h3conn.ngtcp2_conn.?);
        const expired = expiry_ts != std.math.maxInt(u64) and expiry_ts <= now_ts;
        if (expired) {
            quic_runtime.checkClientExpiryResult(ngtcp2.c.ngtcp2_conn_handle_expiry(h3conn.ngtcp2_conn.?, now_ts)) catch |err| return h3conn.callback_error orelse err;
        }

        if (writable and h3conn.http3_ready and self.hasPendingWrite()) {
            try doh3_io.writeHttp3Frames(h3conn);
        } else if (writable or !readable or expired) {
            try quic_udp_channel.flushPendingPackets(h3conn, h3conn.ngtcp2_conn.?);
        }
        var recv_packets: usize = 0;
        while (h3conn.io_turn.canReceive(recv_packets)) : (recv_packets += 1) {
            const received = quic_udp_channel.recvPacket(h3conn, &h3conn.recv_buf) catch |err| {
                if (err == error.Interrupted) continue;
                if (err == error.WouldBlock) {
                    try self.setupHttp3IfReady(h3conn);
                    if (!h3conn.handshake_complete and now_ns >= h3conn.handshake_deadline_ns) {
                        return error.HandshakeTimeout;
                    }
                    return;
                }
                return err;
            };

            const nread = received orelse continue;
            if (nread == 0) continue;

            var path = h3conn.path_storage.path;
            var pi: ngtcp2.PacketInfo = undefined;
            @memset(@as([*]u8, @ptrCast(&pi))[0..@sizeOf(ngtcp2.PacketInfo)], 0);

            const ts = ngtcp2.timestamp();
            const rv = ngtcp2.conn_read_pkt(h3conn.ngtcp2_conn.?, &path, &pi, &h3conn.recv_buf, nread, ts);
            const accepted = quic_runtime.checkClientReadResult(rv) catch |err| return h3conn.callback_error orelse err;
            if (!accepted) continue;
            self.last_used_ns = compat_time.monotonicNs();

            try self.setupHttp3IfReady(h3conn);
            if (h3conn.http3_ready and self.hasPendingWrite()) {
                try doh3_io.writeHttp3Frames(h3conn);
            } else {
                try quic_udp_channel.flushPendingPackets(h3conn, h3conn.ngtcp2_conn.?);
            }
            if (!h3conn.handshake_complete and now_ns >= h3conn.handshake_deadline_ns) {
                return error.HandshakeTimeout;
            }
            _ = try StreamFlow.processChangedStreams(self);

            // Bound reads so a busy socket cannot delay completed responses.
            if (self.readyCount() != 0 and recv_packets + 1 >= READY_YIELD_PACKET_BUDGET) {
                h3conn.io_turn.read_pending = true;
                return;
            }
        }
    }

    fn hasPendingWrite(self: *Self) bool {
        return self.active_writable_streams != 0;
    }

    fn setupHttp3IfReady(self: *Self, h3conn: *Http3Connection) !void {
        if (!h3conn.handshake_complete and ngtcp2.conn_get_handshake_completed(h3conn.ngtcp2_conn.?)) {
            h3conn.handshake_complete = true;
        }
        if (!h3conn.handshake_complete or h3conn.http3_ready) return;

        try doh3_io.setupHttp3(h3conn);
        h3conn.http3_ready = true;

        if (self.conn != h3conn) return;
        self.last_used_ns = compat_time.monotonicNs();
        logger.debug(SCOPE, "DoH3 连接就绪: upstream={s}:{d}", .{ self.config.address, self.config.port });
    }
};
