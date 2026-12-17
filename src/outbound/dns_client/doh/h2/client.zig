// DNS over HTTPS (DoH/2) HTTP/2 client implementation - RFC 8484.

const std = @import("std");
const intrusive_list = @import("../../../../runtime/intrusive_list.zig");
const ready_queue = @import("../../ready_queue.zig");
const request_objects = @import("../../request_objects.zig");
const HttpAuthority = @import("../../../../wire/http_authority.zig");
const async_driver = @import("../../async_driver.zig");
const protocol = @import("../../protocol.zig");
const logger = @import("../../../../observability/logger.zig");
const packet = @import("../../../../wire/dns/mod.zig");
const alpn = @import("../../../../wire/mod.zig").alpn;

const SCOPE = "outbound.dns_client.doh2";
const TLSContext = @import("../../../../transport/tls/context.zig").TLSContext;
const TLSSession = @import("../../../../transport/tls/context.zig").TLSSession;
const ClientSessionCache = @import("../../../../transport/tls/context.zig").ClientSessionCache;
const socks5 = @import("../../../../transport/socks5/mod.zig");
const nghttp2 = @import("../../../../platform/mod.zig").bindings.http2;
const platform = @import("../../../../platform/mod.zig");
const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;
const compat_time = platform.compat.time;
const doh2_session = @import("session.zig");
const doh2_stream = @import("stream.zig");
const doh2_stream_flow = @import("stream_flow.zig");
const doh2_stream_state = @import("stream_state.zig");
const doh2_io = @import("io.zig");
const tls_resumption = @import("../../tls_resumption.zig");
const reuse_limits = @import("../../reuse_limits.zig");

const PendingIoWait = doh2_stream.PendingIoWait;
const StreamContext = doh2_stream.StreamContext;
const Phase = doh2_session.Phase;
const INITIAL_CONCURRENT_STREAMS: usize = 100;

pub const DohClient = struct {
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
    tls_ctx: ?TLSContext = null,
    address: dns_resolve.Address,
    proxy_address: ?dns_resolve.Address = null,
    path: []const u8,
    authority: []u8,
    socket_fd: ?compat_socket.socket_t = null,
    proxy_connect: ?socks5.AsyncNegotiation = null,
    tls_session: ?TLSSession = null,
    tls_session_cache: ClientSessionCache = .{},
    session: ?*nghttp2.nghttp2_session = null,
    callbacks: ?*nghttp2.nghttp2_session_callbacks = null,
    callback_error: ?anyerror = null,
    phase: Phase = .idle,
    connected: bool = false,
    last_used_ns: u64 = 0,
    peer_settings_received: bool = false,
    pending_streams: intrusive_list.List(StreamContext, "pending_link") = .{},
    active_streams: intrusive_list.List(StreamContext, "active_link") = .{},
    ready_streams: ready_queue.Queue(StreamContext) = .{},
    objects: *request_objects.Storage,
    owns_objects: bool,
    leased_streams: usize = 0,
    pending_send: std.ArrayList(u8) = .empty,
    pending_send_off: usize = 0,
    pending_io_wait: PendingIoWait = .none,
    pending_write_wait: PendingIoWait = .none,
    io_continuation: bool = false,
    io_turn_remaining: usize = 0,
    schedule: @import("../../stream_schedule.zig").Schedule(StreamContext) = .{},

    const Self = @This();
    pub const Callbacks = callbacks_impl;
    const callbacks_impl = @import("callbacks.zig").Handler(Self, StreamContext);
    const io_impl = doh2_io.Handler(Self);
    const session_impl = doh2_session.Handler(Self, callbacks_impl);

    pub fn notePeerSettingsReceived(self: *Self) void {
        self.peer_settings_received = true;
    }

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !Self {
        _ = io;
        if (config.request_objects == null and config.request_capacity == 0) return error.InvalidCapacity;
        const addr = try dns_resolve.resolveAddressBlocking(config.address, config.port);
        const proxy_addr = if (config.proxy) |proxy|
            try socks5.resolveProxyAddress(allocator, proxy)
        else
            null;

        const tls_config = config.tls_config orelse return error.TLSConfigRequired;
        const host = tls_config.server_name orelse config.address;
        const authority = try allocator.print("{f}", .{HttpAuthority{ .host = host, .port = config.port, .default_port = 443 }});
        errdefer allocator.free(authority);

        var tls_config_copy = tls_config;
        if (tls_config_copy.alpn_protocols == null) {
            tls_config_copy.alpn_protocols = alpn.DOH2_ALPN[0..];
        }
        var tls_ctx: ?TLSContext = try TLSContext.init(allocator, tls_config_copy, false);
        errdefer if (tls_ctx) |*ctx| ctx.deinit();

        const objects = config.request_objects orelse try request_objects.Storage.create(allocator, config.request_capacity);
        return Self{
            .allocator = allocator,
            .config = config,
            .objects = objects,
            .owns_objects = config.request_objects == null,
            .tls_ctx = tls_ctx,
            .address = addr,
            .proxy_address = proxy_addr,
            .path = "/dns-query",
            .authority = authority,
        };
    }

    pub fn reset(self: *Self) void {
        self.closeConnection();
        StreamState.discardOutstanding(self);
        self.io_continuation = false;
        self.io_turn_remaining = 0;
        self.last_used_ns = 0;
    }

    pub fn deinit(self: *Self) void {
        self.reset();
        StreamState.deinitStreams(self);
        if (self.owns_objects) self.objects.destroy();
        self.allocator.free(self.authority);
        self.pending_send.deinit(self.allocator);
        if (self.tls_ctx) |*ctx| {
            ClientSessionCache.detach(ctx.ctx);
            ctx.deinit();
        }
        self.tls_session_cache.deinit();
    }

    pub fn findActiveStreamById(self: *Self, stream_id: i32) ?*StreamContext {
        return self.objects.getObject(.doh2, self, stream_id);
    }

    fn closeConnection(self: *Self) void {
        session_impl.close(self);
    }

    pub fn markStreamReady(self: *Self, ctx: *StreamContext) void {
        StreamState.markReady(self, ctx);
    }

    fn idleDeadline(self: *Self) ?u64 {
        if (!self.connected or self.active_streams.len != 0 or self.pending_streams.len != 0 or self.pending_send_off < self.pending_send.items.len) return null;
        return self.last_used_ns +| reuse_limits.IDLE_TIMEOUT_NS;
    }

    fn idleExpired(self: *Self, now_ns: u64) bool {
        if (!self.connected) return true;
        const deadline = self.idleDeadline() orelse return false;
        return now_ns >= deadline;
    }

    pub fn idleExpiredForMetrics(self: *Self) bool {
        return self.idleExpired(compat_time.monotonicNs());
    }

    fn ensureConnected(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        const reused_existing = self.connected and !self.idleExpired(now_ns);
        if (reused_existing) return;

        if (self.phase == .active) self.closeConnection();
        const started = self.phase == .idle;
        if (started) try session_impl.startConnection(self);
        // A replaced connection cannot use readiness collected for the old fd.
        try session_impl.driveConnectionSetup(self, if (started) false else readable, if (started) false else writable);

        if (self.phase != .active) return;
        logger.debug(SCOPE, "DoH HTTP/2 连接已建立: upstream={s}:{d}", .{ self.config.address, self.config.port });
    }

    pub const AsyncHandle = StreamContext;
    pub const AsyncPollResult = union(enum) {
        ready: []u8,
        failed: anyerror,
    };
    pub const ReadyResult = struct {
        token: async_driver.QueryToken,
        result: AsyncPollResult,
    };
    const StreamState = doh2_stream_state.Handler(struct {
        pub const StreamContext = doh2_stream.StreamContext;
        pub const AsyncPollResult = DohClient.AsyncPollResult;
        pub const ReadyResult = DohClient.ReadyResult;
        pub const pooled_request_buffer_retain_limit_bytes = reuse_limits.REQUEST_BUFFER_RETAIN_BYTES;
        pub const pooled_response_buffer_retain_limit_bytes = reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES;
    });
    const StreamFlow = doh2_stream_flow.Handler(Self);

    pub fn submitAsync(self: *Self, dns_query: []const u8, deadline_ns: u64) !*AsyncHandle {
        if (dns_query.len < 2) return error.InvalidDnsQuery;
        const original_id = try packet.transaction_id.read(dns_query);

        const stream_ctx = try StreamState.acquire(self);
        errdefer StreamState.release(self, stream_ctx);
        try stream_ctx.prepare(self.allocator, dns_query, deadline_ns, original_id, reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES);

        self.pending_streams.push(stream_ctx);
        self.schedule.add(stream_ctx);
        return stream_ctx;
    }

    /// Takes ownership of dns_query on success.
    pub fn submitOwnedAsync(self: *Self, dns_query: []u8, deadline_ns: u64) !*AsyncHandle {
        if (dns_query.len < 2) return error.InvalidDnsQuery;
        const original_id = try packet.transaction_id.read(dns_query);

        const stream_ctx = try StreamState.acquire(self);
        errdefer StreamState.release(self, stream_ctx);
        stream_ctx.prepareOwned(self.allocator, dns_query, deadline_ns, original_id, reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES);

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

    pub fn readyCount(self: *const Self) usize {
        return self.ready_streams.len;
    }

    pub fn metricsSnapshot(self: *Self) async_driver.DriverMetricsSnapshot {
        const active = self.connected and self.session != null;
        return .{
            .multiplexed_connection_active = active,
            .multiplexed_connection_ready = active,
            .multiplexed_peer_capacity_known = active and self.peer_settings_received,
            .multiplexed_peer_stream_capacity = if (active and self.peer_settings_received) self.outgoingStreamCapacity() else 0,
        };
    }

    fn peerLimitToUsize(limit: u32) u64 {
        if (limit == nghttp2.NGHTTP2_INITIAL_MAX_CONCURRENT_STREAMS) return std.math.maxInt(u32);
        return limit;
    }

    pub fn outgoingStreamCapacity(self: *Self) usize {
        if (!self.connected) return 0;
        if (!self.peer_settings_received) return INITIAL_CONCURRENT_STREAMS;
        const session = self.session orelse return 0;
        const peer_limit = nghttp2.nghttp2_session_get_remote_settings(session, nghttp2.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
        return @intCast(peerLimitToUsize(peer_limit));
    }

    pub fn nextDeadlineNs(self: *Self) ?u64 {
        return self.schedule.nextDeadline() orelse self.idleDeadline();
    }

    pub fn hasWork(self: *Self) bool {
        if (self.ready_streams.len != 0) return true;
        return self.io_continuation;
    }

    pub fn pollFd(self: *Self) ?async_driver.DriverFd {
        var interest: async_driver.DriverInterest = .{};
        var fd = self.socket_fd;
        switch (self.phase) {
            .idle => return null,
            .connecting => {
                if (self.proxy_connect) |*proxy_connect| {
                    fd = proxy_connect.socketFd();
                    switch (proxy_connect.waitFor()) {
                        .read => interest.read = true,
                        .write => interest.write = true,
                        .none => interest.write = true,
                    }
                } else {
                    interest.write = true;
                }
                return .{ .fd = fd orelse return null, .interest = interest };
            },
            .handshaking => {
                if (self.pending_io_wait == .read) interest.read = true;
                if (self.pending_io_wait == .write) interest.write = true;
                return .{ .fd = fd orelse return null, .interest = interest };
            },
            .active => {},
        }

        const tls_session = self.tls_session orelse return null;
        // Read and write may independently wait for the opposite TLS direction.
        if (self.pending_io_wait == .read) interest.read = true;
        if (self.pending_io_wait == .write) interest.write = true;

        var has_output = doh2_stream_flow.pendingNeedsWritable(
            self.pending_streams.len,
            self.active_streams.len,
            self.outgoingStreamCapacity(),
        ) or self.pending_send_off < self.pending_send.items.len;
        if (self.active_streams.len != 0 or tls_session.hasPendingPlaintext()) {
            interest.read = true;
        }
        if (self.session) |session| {
            if (nghttp2.nghttp2_session_want_read(session) != 0) interest.read = true;
            has_output = has_output or nghttp2.nghttp2_session_want_write(session) != 0;
        }
        if (self.pending_write_wait == .read) {
            interest.read = true;
        } else if (has_output or self.pending_write_wait == .write) {
            interest.write = true;
        }
        return .{ .fd = tls_session.socket_fd, .interest = interest };
    }

    /// Use the owner's monotonic timestamp for this turn's idle/connection decisions.
    pub fn drive(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        self.schedule.expire(self, now_ns);
        // Pending cancellation must not depend on completing TCP/TLS setup.
        if (!self.connected) try StreamFlow.submitPendingStreams(self);
        const has_transport_work = self.pending_streams.len != 0 or self.active_streams.len != 0 or self.pending_send_off < self.pending_send.items.len;
        if (!has_transport_work) {
            if (!self.connected or self.idleExpired(now_ns)) {
                self.closeConnection();
                return;
            }
        } else {
            self.ensureConnected(now_ns, readable, writable) catch |err| {
                self.discardCachedTlsSessionAfterFailure(err);
                self.failAllStreams(err);
                self.closeConnection();
                return err;
            };
        }
        if (!self.connected) return;

        StreamFlow.submitPendingStreams(self) catch |err| {
            self.discardCachedTlsSessionAfterFailure(err);
            self.failAllStreams(err);
            self.closeConnection();
            return err;
        };

        // Successful cancellation still requires I/O to flush queued RST_STREAM frames.
        _ = StreamFlow.cancelCanceledStreams(self) catch |err| {
            self.closeConnection();
            self.failAllStreams(err);
            return err;
        };

        io_impl.driveConnectionOnce(self, readable, writable) catch |err| {
            self.discardCachedTlsSessionAfterFailure(err);
            self.failAllStreams(err);
            self.closeConnection();
            return err;
        };

        self.reapFinishedStreams();
    }

    fn failAllStreams(self: *Self, err: anyerror) void {
        StreamState.failAll(self, err);
    }

    fn discardCachedTlsSessionAfterFailure(self: *Self, err: anyerror) void {
        if (!tls_resumption.shouldDiscardAfterHandshakeFailure(err)) return;
        self.tls_session_cache.deinit();
    }

    fn reapFinishedStreams(self: *Self) void {
        StreamState.reapFinished(self);
    }
};
