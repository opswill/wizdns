// DNS over HTTPS HTTP/1.1 client connection, request and response lifecycle.

const std = @import("std");
const intrusive_list = @import("../../../../runtime/intrusive_list.zig");
const ready_queue = @import("../../ready_queue.zig");
const request_objects = @import("../../request_objects.zig");
const HttpAuthority = @import("../../../../wire/http_authority.zig");
const async_driver = @import("../../async_driver.zig");
const protocol = @import("../../protocol.zig");
const logger = @import("../../../../observability/logger.zig");
const packet = @import("../../../../wire/dns/mod.zig");
const http1_wire = @import("../../../../wire/http1.zig");
const alpn = @import("../../../../wire/mod.zig").alpn;

const SCOPE = "outbound.dns_client.doh1";
const TLSContext = @import("../../../../transport/tls/context.zig").TLSContext;
const TLSSession = @import("../../../../transport/tls/context.zig").TLSSession;
const ClientSessionCache = @import("../../../../transport/tls/context.zig").ClientSessionCache;
const socks5 = @import("../../../../transport/socks5/mod.zig");
const platform = @import("../../../../platform/mod.zig");
const compat_net = platform.compat.net;
const compat_socket = platform.compat.socket;
const dns_resolve = platform.compat.dns_resolve;
const compat_time = platform.compat.time;
const doh1_http = @import("http.zig");
const doh1_request_pool = @import("request_pool.zig");
const doh1_request_context = @import("request_context.zig");
const doh1_session = @import("session.zig");
const tls_resumption = @import("../../tls_resumption.zig");
const reuse_limits = @import("../../reuse_limits.zig");

const Phase = doh1_session.Phase;

const PendingIoWait = enum {
    none,
    read,
    write,
};

/// All operations run on the owning driver thread; external metrics use RuntimeLane snapshots.
pub const Doh1Client = struct {
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
    tls_ctx: ?TLSContext = null,
    address: dns_resolve.Address,
    proxy_address: ?dns_resolve.Address = null,
    socket_fd: ?compat_socket.socket_t = null,
    tls_session: ?TLSSession = null,
    tls_session_cache: ClientSessionCache = .{},
    proxy_connect: ?socks5.AsyncNegotiation = null,
    phase: Phase = .idle,
    connected: bool = false,
    last_used_ns: u64 = 0,
    request_head_prefix: []const u8,
    pending_requests: intrusive_list.List(RequestContext, "pending_link") = .{},
    active_request: ?*RequestContext = null,
    ready_requests: ready_queue.Queue(RequestContext) = .{},
    objects: *request_objects.Storage,
    owns_objects: bool,
    pending_io_wait: PendingIoWait = .none,

    const Self = @This();
    const RequestContext = doh1_request_context.RequestContext;

    pub const AsyncHandle = RequestContext;
    pub const AsyncPollResult = union(enum) {
        ready: []u8,
        failed: anyerror,
    };
    pub const ReadyResult = struct {
        token: async_driver.QueryToken,
        result: AsyncPollResult,
    };

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !Self {
        _ = io;
        const addr = try dns_resolve.resolveAddressBlocking(config.address, config.port);
        const proxy_addr = if (config.proxy) |proxy|
            try socks5.resolveProxyAddress(allocator, proxy)
        else
            null;

        const tls_config = config.tls_config orelse return error.TLSConfigRequired;
        var tls_config_copy = tls_config;
        if (tls_config_copy.alpn_protocols == null) {
            tls_config_copy.alpn_protocols = alpn.DOH1_ALPN[0..];
        }
        var tls_ctx: ?TLSContext = try TLSContext.init(allocator, tls_config_copy, false);
        errdefer if (tls_ctx) |*ctx| ctx.deinit();

        const request_head_prefix = try allocator.print(
            "POST /dns-query HTTP/1.1\r\nHost: {f}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: ",
            .{HttpAuthority{ .host = tls_config.server_name orelse config.address, .port = config.port, .default_port = 443 }},
        );
        errdefer allocator.free(request_head_prefix);

        const objects = config.request_objects orelse try request_objects.Storage.create(allocator, 2);
        return Self{
            .allocator = allocator,
            .config = config,
            .objects = objects,
            .owns_objects = config.request_objects == null,
            .tls_ctx = tls_ctx,
            .address = addr,
            .proxy_address = proxy_addr,
            .request_head_prefix = request_head_prefix,
        };
    }

    pub fn reset(self: *Self) void {
        self.closeConnection();
        doh1_request_pool.discardOutstanding(self);
        self.last_used_ns = 0;
    }

    pub fn deinit(self: *Self) void {
        self.reset();
        if (self.owns_objects) self.objects.destroy();
        self.allocator.free(self.request_head_prefix);
        if (self.tls_ctx) |*ctx| {
            ClientSessionCache.detach(ctx.ctx);
            ctx.deinit();
        }
        self.tls_session_cache.deinit();
    }

    pub fn idleDeadline(self: *Self) ?u64 {
        if (!self.connected or self.active_request != null or self.pending_requests.len != 0) return null;
        return self.last_used_ns +| reuse_limits.IDLE_TIMEOUT_NS;
    }

    fn idleExpired(self: *Self, now_ns: u64) bool {
        if (!self.connected) return true;
        const deadline = self.idleDeadline() orelse return false;
        return now_ns >= deadline;
    }

    pub fn isReadyForReuse(self: *Self) bool {
        if (!self.connected) return false;
        const deadline = self.idleDeadline() orelse return true;
        return compat_time.monotonicNs() < deadline;
    }

    pub fn metricsSnapshot(self: *Self) async_driver.DriverMetricsSnapshot {
        const ready = self.isReadyForReuse();
        return .{
            .multiplexed_connection_active = self.phase != .idle,
            .multiplexed_connection_ready = ready,
            .multiplexed_peer_capacity_known = ready,
            .multiplexed_peer_stream_capacity = if (ready) 1 else 0,
        };
    }

    pub fn submitAsync(self: *Self, dns_query: []const u8) !*AsyncHandle {
        if (dns_query.len < 2) return error.InvalidDnsQuery;
        const original_id = try packet.transaction_id.read(dns_query);

        const req = try doh1_request_pool.acquire(self);
        errdefer doh1_request_pool.release(self, req);
        try req.prepare(
            self.allocator,
            dns_query,
            original_id,
            self.request_head_prefix,
        );

        self.pending_requests.push(req);
        return req;
    }

    pub fn cancelAsync(self: *Self, handle: *AsyncHandle) void {
        if (handle.reaped) return;
        handle.canceled = true;
        if (self.active_request != handle) {
            self.pending_requests.remove(handle);
            doh1_request_pool.markFailed(self, handle, error.Canceled);
        }
    }

    pub fn takeReadyResult(self: *Self, allocator: std.mem.Allocator) !?ReadyResult {
        const handle = self.ready_requests.pop() orelse return null;
        const token = handle.token;
        const result = self.pollAsyncResult(handle, allocator) catch |err| {
            doh1_request_pool.release(self, handle);
            return .{ .token = token, .result = .{ .failed = err } };
        };
        return .{ .token = token, .result = result };
    }

    fn pollAsyncResult(self: *Self, handle: *AsyncHandle, allocator: std.mem.Allocator) !AsyncPollResult {
        const done = handle.reaped and (handle.response_complete or handle.failed != null);
        if (!done) handle.failed = error.InvalidReadyState;

        if (handle.failed) |err| {
            doh1_request_pool.release(self, handle);
            return .{ .failed = err };
        }
        if (handle.status_code != 200) {
            logger.warn(SCOPE, "DoH HTTP/1.1 错误响应: upstream={s} status={d}", .{ self.config.address, handle.status_code });
            doh1_request_pool.release(self, handle);
            return .{ .failed = error.HttpError };
        }

        const original_dns_id = handle.original_dns_id;
        const response = try doh1_http.materializeDnsBody(allocator, handle);
        doh1_request_pool.release(self, handle);

        if (response.len < 2) {
            allocator.free(response);
            return .{ .failed = error.EmptyResponse };
        }
        packet.transaction_id.writeAssumeCapacity(response, original_dns_id);
        return .{ .ready = response };
    }

    pub fn readyCount(self: *const Self) usize {
        return self.ready_requests.len;
    }

    pub fn resetAfterRequestTimeout(self: *Self) void {
        if (self.active_request) |req| {
            if (req.canceled and req.request_offset > 0) {
                doh1_request_pool.failActiveAndPending(self, error.Timeout);
                self.closeConnection();
            }
        }
    }

    pub fn pollFd(self: *Self) ?async_driver.DriverFd {
        var interest: async_driver.DriverInterest = .{};
        var fd = self.socket_fd;
        switch (self.phase) {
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
            },
            .handshaking => {
                if (self.pending_io_wait == .read) interest.read = true;
                if (self.pending_io_wait == .write) interest.write = true;
            },
            .active => {
                if (self.pending_io_wait == .read) interest.read = true;
                if (self.pending_io_wait == .write) interest.write = true;
                if (interest.hasAny()) return .{ .fd = fd orelse return null, .interest = interest };

                if (self.active_request) |req| {
                    if (req.request_offset < req.request_data.items.len) {
                        interest.write = true;
                    } else {
                        interest.read = true;
                    }
                } else if (self.pending_requests.len != 0) {
                    interest.write = true;
                } else {
                    interest.read = true;
                }

                if (self.tls_session) |*tls_session| {
                    if (tls_session.hasPendingPlaintext()) interest.read = true;
                }
            },
            .idle => return null,
        }

        return .{ .fd = fd orelse return null, .interest = interest };
    }

    /// Use the owner's monotonic timestamp for this turn's idle/connection decisions.
    pub fn drive(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        while (true) {
            if (self.active_request == null) {
                if (self.pending_requests.len == 0) {
                    if (!self.connected or self.idleExpired(now_ns)) {
                        self.closeConnection();
                        return;
                    }
                    const session = &(self.tls_session orelse return error.ProtocolHandlerNotInitialized);
                    if (readable or (writable and self.pending_io_wait == .write) or session.hasPendingPlaintext()) {
                        var scratch: [1]u8 = undefined;
                        _ = session.read(&scratch) catch |err| switch (err) {
                            error.WouldBlockRead => {
                                self.pending_io_wait = .read;
                                return;
                            },
                            error.WouldBlockWrite => {
                                self.pending_io_wait = .write;
                                return;
                            },
                            else => {
                                self.closeConnection();
                                return;
                            },
                        };
                        // No request owns input here: EOF and unsolicited plaintext retire the connection.
                        self.closeConnection();
                    }
                    return;
                }
                self.active_request = self.pending_requests.pop();
            }

            const req = self.active_request.?;
            if (req.canceled) {
                // Only reset the connection if bytes of this request were already written on the wire.
                if (req.request_offset > 0) self.closeConnection();
                doh1_request_pool.markFailed(self, req, error.Canceled);
                self.active_request = null;
                continue;
            }

            const started = self.ensureConnectionStarted(now_ns) catch |err| {
                if (tls_resumption.shouldDiscardAfterHandshakeFailure(err)) self.tls_session_cache.deinit();
                self.closeConnection();
                doh1_request_pool.failActiveAndPending(self, err);
                return err;
            };
            // The turn's readiness belongs to the connection that may just have
            // been replaced; never apply it to the new connect.
            self.driveConnectionSetup(now_ns, if (started) false else readable, if (started) false else writable) catch |err| {
                if (tls_resumption.shouldDiscardAfterHandshakeFailure(err)) self.tls_session_cache.deinit();
                self.closeConnection();
                doh1_request_pool.failActiveAndPending(self, err);
                return err;
            };
            if (self.phase != .active) return;

            const session = &(self.tls_session orelse return error.ProtocolHandlerNotInitialized);
            while (req.request_offset < req.request_data.items.len) {
                const n = session.write(req.request_data.items[req.request_offset..]) catch |err| {
                    if (err == error.WouldBlockRead) {
                        self.pending_io_wait = .read;
                        return;
                    }
                    if (err == error.WouldBlockWrite) {
                        self.pending_io_wait = .write;
                        return;
                    }
                    self.closeConnection();
                    doh1_request_pool.failActiveAndPending(self, err);
                    return;
                };
                if (n == 0) {
                    self.closeConnection();
                    doh1_request_pool.failActiveAndPending(self, error.ConnectionClosed);
                    return;
                }
                req.request_offset += n;
                self.last_used_ns = now_ns;
                self.pending_io_wait = .none;
            }

            if (!readable and !session.hasPendingPlaintext()) {
                self.pending_io_wait = .read;
                return;
            }

            self.readResponse(req, now_ns) catch |err| {
                if (err == error.WouldBlockRead) {
                    self.pending_io_wait = .read;
                    return;
                }
                if (err == error.WouldBlockWrite) {
                    self.pending_io_wait = .write;
                    return;
                }
                self.closeConnection();
                doh1_request_pool.failActiveAndPending(self, err);
                return;
            };

            self.pending_io_wait = .none;
            doh1_request_pool.markReady(self, req);
            self.active_request = null;
            if (req.connection_close) self.closeConnection();
        }
    }

    fn ensureConnectionStarted(self: *Self, now_ns: u64) !bool {
        if (self.phase == .active and !self.idleExpired(now_ns)) return false;
        if (self.phase == .connecting or self.phase == .handshaking) return false;
        self.closeConnection();

        if (self.config.proxy) |proxy| {
            self.proxy_connect = socks5.AsyncNegotiation.initResolved(proxy, self.address, self.proxy_address orelse return error.InvalidState);
            self.proxy_connect.?.socket_retirement = self.config.socket_retirement;
            if (self.proxy_connect) |*proxy_connect| {
                _ = try proxy_connect.drive(false, false);
            }
        } else {
            self.socket_fd = try doh1_session.openTcpSocket(self.config, self.address);
        }
        self.phase = .connecting;
        self.connected = false;
        self.pending_io_wait = .write;
        return true;
    }

    fn driveConnectionSetup(self: *Self, now_ns: u64, readable: bool, writable: bool) !void {
        while (true) {
            switch (self.phase) {
                .idle => return,
                .connecting => {
                    const fd = if (self.proxy_connect) |*proxy_connect| blk: {
                        switch (try proxy_connect.drive(readable, writable)) {
                            .pending => return,
                            .connected => {},
                        }
                        const connected_fd = try proxy_connect.takeSocket();
                        proxy_connect.deinit();
                        self.proxy_connect = null;
                        self.socket_fd = connected_fd;
                        break :blk connected_fd;
                    } else blk: {
                        if (!readable and !writable) return;
                        const direct_fd = self.socket_fd orelse return error.ProtocolHandlerNotInitialized;
                        if (!try compat_net.connectCompleted(direct_fd)) {
                            if (readable) return error.ConnectFailed;
                            return;
                        }
                        break :blk direct_fd;
                    };
                    const tls_ctx = &self.tls_ctx.?;
                    self.tls_session_cache.attach(tls_ctx.ctx);
                    var tls_session = try doh1_session.finishConnect(tls_ctx, fd, self.config.tls_config.?.server_name orelse self.config.address);
                    errdefer tls_session.deinit();
                    if (tls_session.ssl) |handle| self.tls_session_cache.applyTo(handle);
                    self.tls_session = tls_session;
                    self.phase = .handshaking;
                    self.pending_io_wait = .write;
                },
                .handshaking => {
                    const session = &(self.tls_session orelse return error.ProtocolHandlerNotInitialized);
                    switch (try doh1_session.driveHandshake(session)) {
                        .need_read => {
                            self.pending_io_wait = .read;
                            return;
                        },
                        .need_write => {
                            self.pending_io_wait = .write;
                            return;
                        },
                        .active => {},
                    }
                    self.phase = .active;
                    self.connected = true;
                    self.last_used_ns = now_ns;
                    self.pending_io_wait = .none;
                    logger.debug(SCOPE, "DoH HTTP/1.1 连接已建立: upstream={s}:{d}", .{ self.config.address, self.config.port });
                    return;
                },
                .active => return,
            }
        }
    }

    fn closeConnection(self: *Self) void {
        if (self.proxy_connect) |*proxy_connect| {
            proxy_connect.deinit();
            self.proxy_connect = null;
        }
        doh1_session.close(self.config.socket_retirement, &self.tls_session, &self.socket_fd);
        self.phase = .idle;
        self.connected = false;
        self.pending_io_wait = .none;
    }

    fn readResponse(self: *Self, req: *RequestContext, now_ns: u64) !void {
        const session = &(self.tls_session orelse return error.ProtocolHandlerNotInitialized);

        while (true) {
            try req.response_data.ensureUnusedCapacity(self.allocator, 4096);
            const spare = req.response_data.unusedCapacitySlice();
            const n = session.read(spare[0..@min(spare.len, 4096)]) catch |err| return err;
            if (n == 0) {
                if (req.header_len != 0 and req.body_mode == .close_delimited) {
                    req.body_len = req.response_data.items.len - req.header_len;
                    req.response_complete = true;
                    req.connection_close = true;
                    return;
                }
                return error.ConnectionClosed;
            }

            req.response_data.items.len += n;
            self.last_used_ns = now_ns;
            if (try self.tryFinalizeResponse(req)) return;
            if (req.header_len != 0 and req.body_mode == .close_delimited and req.response_data.items.len - req.header_len > packet.framing.MAX_PAYLOAD_BYTES) {
                return error.PayloadTooLarge;
            }
            // SSL_pending does not include unread encrypted records; drain to WANT_READ/WRITE.
        }
    }

    fn tryFinalizeResponse(self: *Self, req: *RequestContext) !bool {
        _ = self;
        if (req.header_len == 0) {
            while (true) {
                req.header_len = (try http1_wire.findHeaderBlockEnd(req.response_data.items)) orelse return false;
                try doh1_http.parseResponseHead(req);
                if (req.status_code < 100 or req.status_code >= 200 or req.status_code == 101) break;

                const remaining_len = req.response_data.items.len - req.header_len;
                @memmove(req.response_data.items[0..remaining_len], req.response_data.items[req.header_len..]);
                req.response_data.items.len = remaining_len;
                req.status_code = 0;
                req.header_len = 0;
                req.body_len = 0;
                req.body_mode = .none;
                req.chunked_scanner = .{};
                req.connection_close = false;
            }
        }

        if (!try doh1_http.advanceResponseBody(req, req.response_data.items[req.header_len..])) return false;
        req.response_complete = true;
        return true;
    }
};
