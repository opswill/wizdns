// DoT upstream async client driver.

const std = @import("std");
const socket_retirement = @import("../../../runtime/socket_retirement.zig");
const protocol = @import("../protocol.zig");
const async_driver = @import("../async_driver.zig");
const TLSContext = @import("../../../transport/tls/context.zig").TLSContext;
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const ClientSessionCache = @import("../../../transport/tls/context.zig").ClientSessionCache;
const socks5 = @import("../../../transport/socks5/mod.zig");
const platform = @import("../../../platform/mod.zig");
const logger = @import("../../../observability/logger.zig");
const dns_resolve = platform.compat.dns_resolve;
const compat_net = platform.compat.net;

const SCOPE = "outbound.dns_client.dot";
const compat_socket = platform.compat.socket;
const compat_time = platform.compat.time;
const framed_dns = @import("../dns_stream/framed_dns.zig");
const framed_stream_queues = @import("../dns_stream/queues.zig");
const dot_session = @import("session.zig");
const tls_resumption = @import("../tls_resumption.zig");
const reuse_limits = @import("../reuse_limits.zig");

const Phase = dot_session.Phase;

pub const DotAsyncDriver = struct {
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
    tls_ctx: ?TLSContext = null,
    address: dns_resolve.Address,
    proxy_address: ?dns_resolve.Address = null,
    socket_fd: ?compat_socket.socket_t = null,
    socket_generation: u64 = 0,
    proxy_connect: ?socks5.AsyncNegotiation = null,
    tls_session: ?TLSSession = null,
    tls_session_cache: ClientSessionCache = .{},
    phase: Phase = .idle,
    handshake_interest: async_driver.DriverInterest = .{},
    write_needs_read: bool = false,
    read_needs_write: bool = false,
    last_used_ns: u64 = 0,
    response_reader: framed_dns.ResponseReader = .{},
    connection_reuse_total: u64 = 0,
    requests: framed_stream_queues.Requests,

    pub fn init(allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !*DotAsyncDriver {
        if (config.protocol != .dot) return error.UnsupportedProtocol;
        const tls_config = config.tls_config orelse return error.TLSConfigRequired;

        const self = try allocator.create(DotAsyncDriver);
        errdefer allocator.destroy(self);

        const address = try dns_resolve.resolveAddressBlocking(config.address, config.port);
        const proxy_address = if (config.proxy) |proxy| try socks5.resolveProxyAddress(allocator, proxy) else null;

        var tls_config_copy = tls_config;
        tls_config_copy.alpn_protocols = null;
        var tls_ctx = try TLSContext.init(allocator, tls_config_copy, false);
        errdefer tls_ctx.deinit();

        self.* = .{
            .allocator = allocator,
            .config = config,
            .tls_ctx = tls_ctx,
            .address = address,
            .proxy_address = proxy_address,
            .requests = try framed_stream_queues.Requests.init(allocator, config),
        };
        return self;
    }

    pub fn asDriver(self: *DotAsyncDriver) async_driver.AsyncDriver {
        return .{
            .ptr = self,
            .vtable = &.{
                .bind_retirement = bindRetirementImpl,
                .submit = submitImpl,
                .submit_owned = submitOwnedImpl,
                .cancel = cancelImpl,
                .next_deadline_ns = nextDeadlineNsImpl,
                .poll_fd = pollFdImpl,
                .on_event = onEventImpl,
                .on_timeout = onTimeoutImpl,
                .metrics = metricsImpl,
                .has_work = hasWorkImpl,
                .deinit = deinitImpl,
            },
        };
    }

    fn bindRetirementImpl(ptr: *anyopaque, sink: ?socket_retirement.Sink) void {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        self.config.socket_retirement = sink;
        if (self.proxy_connect) |*proxy_connect| proxy_connect.socket_retirement = sink;
    }

    fn submitImpl(ptr: *anyopaque, req: async_driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        if (req.dns_query.len < 2) return error.InvalidDnsPacket;

        if (self.phase == .active and !self.idleExpired(compat_time.monotonicNs())) {
            self.connection_reuse_total +%= 1;
        }
        try self.requests.enqueue(req.token, req.dns_query, req.deadline_ns);
    }

    fn submitOwnedImpl(ptr: *anyopaque, req: async_driver.OwnedQueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        if (req.dns_query.len < 2) return error.InvalidDnsPacket;

        if (self.phase == .active and !self.idleExpired(compat_time.monotonicNs())) {
            self.connection_reuse_total +%= 1;
        }
        try self.requests.enqueueOwned(req.token, req.dns_query, req.deadline_ns);
    }

    fn hasWorkImpl(ptr: *anyopaque) bool {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.requests.completed.len != 0;
    }

    fn metricsImpl(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        const ready = self.phase == .active and !self.idleExpired(compat_time.monotonicNs());
        return .{
            .connection_reuse_total = self.connection_reuse_total,
            .multiplexed_connection_active = self.phase != .idle,
            .multiplexed_connection_ready = ready,
            .multiplexed_peer_capacity_known = ready,
            .multiplexed_peer_stream_capacity = if (ready) framed_dns.STREAM_PIPELINE_DEPTH else 0,
        };
    }

    fn cancelImpl(ptr: *anyopaque, token: async_driver.QueryToken) void {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        self.requests.cancel(token);
    }

    fn nextDeadlineNsImpl(ptr: *anyopaque) ?u64 {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.requests.nextDeadline() orelse self.idleDeadline();
    }

    fn pollFdImpl(ptr: *anyopaque) ?async_driver.DriverFd {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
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
            .handshaking => interest = self.handshake_interest,
            .active => {
                if (self.requests.inflight.head) |head| {
                    // Writes advance in order, even when responses arrive out of order.
                    const tail = self.requests.inflight.tail.?;
                    const sending = tail.send_off < tail.framed_query.len;
                    const receiving = head.send_off == head.framed_query.len;
                    interest.read = self.write_needs_read or (receiving and !self.read_needs_write);
                    interest.write = self.read_needs_write or (sending and !self.write_needs_read);
                }
            },
            .idle => {},
        }
        return .{ .fd = fd orelse return null, .interest = interest };
    }

    fn onEventImpl(
        ptr: *anyopaque,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        try self.requests.drain(allocator, out);
        if (self.idleDeadline()) |deadline| if (now_ns >= deadline) self.closeConnection();
        const inspect_read = io_ready.readable or io_ready.terminal;
        const has_ready_io = inspect_read or io_ready.writable;
        if (inspect_read and self.requests.pending.len == 0) self.closeIdleIfReadable();
        if (!has_ready_io) self.expireTimedOut(now_ns);
        const generation_before = self.socket_generation;
        self.maybeStartNext(now_ns) catch |err| {
            self.discardCachedTlsSessionAfterFailure(err);
            self.failActiveAndPending(err);
            try self.requests.drain(allocator, out);
            return;
        };
        // maybeStartNext may replace an idle connection after this turn's
        // readiness was collected for the old fd.
        const drive_ready = if (self.socket_generation != generation_before) async_driver.DriverReady{} else io_ready;
        self.driveIo(now_ns, drive_ready.readable or drive_ready.terminal, drive_ready.writable, drive_ready.terminal) catch |err| {
            self.discardCachedTlsSessionAfterFailure(err);
            self.failActiveAndPending(err);
            try self.requests.drain(allocator, out);
            return;
        };
        if (has_ready_io) {
            self.expireTimedOut(now_ns);
            if (self.phase != .idle and self.phase != .active and self.requests.pending.len == 0 and self.requests.inflight.len == 0) {
                self.closeConnection();
            }
        }
        try self.requests.drain(allocator, out);
        return;
    }

    fn onTimeoutImpl(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        return onEventImpl(ptr, now_ns, .{}, allocator, out);
    }

    fn maybeStartNext(self: *DotAsyncDriver, now_ns: u64) !void {
        while (self.requests.inflight.len < framed_dns.STREAM_PIPELINE_DEPTH) {
            if (self.requests.pending.len == 0) {
                if (self.requests.inflight.len == 0 and self.phase != .idle and (self.phase != .active or self.idleExpired(now_ns))) self.closeConnection();
                return;
            }
            if (self.phase == .active and self.requests.inflight.len == 0) self.closeIdleIfReadable();
            try self.ensureConnection();
            if (self.phase != .active) return;

            _ = try self.requests.moveNext();
        }
    }

    fn ensureConnection(self: *DotAsyncDriver) !void {
        if (self.phase != .idle) return;
        if (self.socket_fd != null or self.tls_session != null) self.closeConnection();

        if (self.config.proxy) |proxy| {
            self.proxy_connect = socks5.AsyncNegotiation.initResolved(proxy, self.address, self.proxy_address orelse return error.InvalidState);
            self.proxy_connect.?.socket_retirement = self.config.socket_retirement;
        } else {
            self.socket_fd = try dot_session.openTcpSocket(self.config, self.address);
            self.socket_generation +%= 1;
        }
        self.phase = .connecting;
    }

    fn finishConnect(self: *DotAsyncDriver) !void {
        const fd = self.socket_fd orelse return error.ProtocolHandlerNotInitialized;
        const tls_session = try dot_session.finishConnect(
            &self.tls_ctx.?,
            fd,
            self.config.tls_config.?.server_name orelse self.config.address,
            &self.tls_session_cache,
        );

        self.tls_session = tls_session;
        self.phase = .handshaking;
        self.handshake_interest = .{ .read = true, .write = true };
    }

    fn driveIo(self: *DotAsyncDriver, now_ns: u64, readable: bool, writable: bool, terminal: bool) !void {
        while (true) {
            switch (self.phase) {
                .idle => return,
                .connecting => {
                    if (self.proxy_connect) |*proxy_connect| {
                        switch (try proxy_connect.drive(readable, writable)) {
                            .pending => return,
                            .connected => {},
                        }
                        const connected_fd = try proxy_connect.takeSocket();
                        proxy_connect.deinit();
                        self.proxy_connect = null;
                        self.socket_fd = connected_fd;
                        self.socket_generation +%= 1;
                    } else {
                        if (!writable and !terminal) return;
                        const fd = self.socket_fd orelse return error.ProtocolHandlerNotInitialized;
                        if (!try compat_net.connectCompleted(fd)) {
                            if (terminal) return error.ConnectFailed;
                            return;
                        }
                    }
                    try self.finishConnect();
                },
                .handshaking => {
                    const session = &self.tls_session.?;
                    switch (try dot_session.driveHandshake(session)) {
                        .need_read => {
                            self.handshake_interest = .{ .read = true };
                            return;
                        },
                        .need_write => {
                            self.handshake_interest = .{ .write = true };
                            return;
                        },
                        .active => {},
                    }
                    self.phase = .active;
                    self.last_used_ns = now_ns;
                    logger.debug(SCOPE, "DoT TLS 握手完成: upstream={s}:{d}", .{ self.config.address, self.config.port });
                    if (self.requests.inflight.len == 0) {
                        try self.maybeStartNext(now_ns);
                        if (self.requests.inflight.len == 0) return;
                    }
                },
                .active => {
                    if (self.requests.inflight.len == 0) return;

                    const session = &self.tls_session.?;
                    const active = self.requests.inflight.head.?;
                    if (!self.write_needs_read or readable) {
                        var write_ctx = WriteContext{ .driver = self, .session = session, .now_ns = now_ns };
                        const result = try framed_dns.flushInflightWrites(active, &write_ctx, writeTlsBytes);
                        self.write_needs_read = result == .blocked_read;
                    }
                    if (active.send_off < active.framed_query.len) return;

                    const can_read = readable or (self.read_needs_write and writable);
                    if (!can_read and !self.response_reader.hasBuffered() and !session.hasPendingPlaintext()) return;

                    self.read_needs_write = false;
                    self.response_reader.readResponse(self.requests.objects.allocator, active, self, readResponseBytes) catch |err| switch (err) {
                        error.WouldBlockRead => return,
                        error.WouldBlockWrite => {
                            self.read_needs_write = true;
                            return;
                        },
                        else => return err,
                    };

                    self.last_used_ns = now_ns;
                    try self.requests.completeResponse();
                    try self.maybeStartNext(now_ns);
                    if (self.phase != .active or self.requests.inflight.len == 0) return;
                },
            }
        }
    }

    fn expireTimedOut(self: *DotAsyncDriver, now_ns: u64) void {
        if (self.requests.expire(now_ns)) {
            if (self.phase != .active) self.discardCachedTlsSessionAfterFailure(error.Timeout);
            self.failActiveAndPending(error.Timeout);
        }
    }

    const WriteContext = struct {
        driver: *DotAsyncDriver,
        session: *TLSSession,
        now_ns: u64,
    };

    fn writeTlsBytes(ctx: *WriteContext, bytes: []const u8) !framed_dns.WriteOutcome {
        const n = ctx.session.write(bytes) catch |err| switch (err) {
            error.WouldBlockRead => return .would_block_read,
            error.WouldBlockWrite => return .would_block_write,
            else => return err,
        };
        if (n == 0) return error.BrokenPipe;
        ctx.driver.last_used_ns = ctx.now_ns;
        return .{ .wrote = n };
    }

    fn readResponseBytes(self: *DotAsyncDriver, buffer: []u8) !usize {
        const count = try self.tls_session.?.read(buffer);
        if (count == 0) return error.EndOfStream;
        return count;
    }

    fn closeIdleIfReadable(self: *DotAsyncDriver) void {
        if (self.phase != .active or self.requests.inflight.len != 0) return;
        const session = if (self.tls_session) |*session| session else return;
        if (self.response_reader.hasBuffered()) {
            self.closeConnection();
            return;
        }
        var scratch: [1]u8 = undefined;
        _ = session.read(scratch[0..]) catch |err| switch (err) {
            error.WouldBlockRead, error.WouldBlockWrite => return,
            else => {
                self.closeConnection();
                return;
            },
        };
        self.closeConnection();
    }

    fn failActiveAndPending(self: *DotAsyncDriver, err: anyerror) void {
        logger.warn(SCOPE, "DoT 连接错误，所有请求失败: upstream={s}:{d} error={s}", .{ self.config.address, self.config.port, @errorName(err) });
        self.requests.failAll(err);
        self.closeConnection();
    }

    fn discardCachedTlsSessionAfterFailure(self: *DotAsyncDriver, err: anyerror) void {
        if (!tls_resumption.shouldDiscardAfterHandshakeFailure(err)) return;
        self.tls_session_cache.deinit();
    }

    fn idleDeadline(self: *DotAsyncDriver) ?u64 {
        if (self.phase != .active or self.requests.pending.len != 0 or self.requests.inflight.len != 0) return null;
        return self.last_used_ns +| reuse_limits.IDLE_TIMEOUT_NS;
    }

    fn idleExpired(self: *DotAsyncDriver, now_ns: u64) bool {
        if (self.phase != .active) return true;
        const deadline = self.idleDeadline() orelse return false;
        return now_ns >= deadline;
    }

    fn closeConnection(self: *DotAsyncDriver) void {
        self.response_reader.reset();
        const had_connection = self.socket_fd != null or self.tls_session != null or self.proxy_connect != null;
        if (self.proxy_connect) |*proxy_connect| {
            proxy_connect.deinit();
            self.proxy_connect = null;
        }
        dot_session.close(self.config.socket_retirement, &self.tls_session, &self.socket_fd);
        if (had_connection) self.socket_generation +%= 1;
        self.phase = .idle;
        self.read_needs_write = false;
        self.write_needs_read = false;
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *DotAsyncDriver = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn deinit(self: *DotAsyncDriver) void {
        self.closeConnection();
        self.requests.deinit();
        if (self.tls_ctx) |*ctx| {
            ClientSessionCache.detach(ctx.ctx);
            ctx.deinit();
        }
        self.tls_session_cache.deinit();
        self.allocator.destroy(self);
    }
};
