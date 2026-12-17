// TCP upstream async client driver.

const std = @import("std");
const socket_retirement = @import("../../../runtime/socket_retirement.zig");
const protocol = @import("../protocol.zig");
const async_driver = @import("../async_driver.zig");
const platform = @import("../../../platform/mod.zig");
const logger = @import("../../../observability/logger.zig");
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "outbound.dns_client.tcp";
const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const compat_time = platform.compat.time;
const framed_dns = @import("../dns_stream/framed_dns.zig");
const framed_stream_queues = @import("../dns_stream/queues.zig");
const reuse_limits = @import("../reuse_limits.zig");
const socks5 = @import("../../../transport/socks5/mod.zig");

pub const TcpAsyncDriver = struct {
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
    address: dns_resolve.Address,
    proxy_address: ?dns_resolve.Address = null,
    socket_fd: ?compat_socket.socket_t = null,
    socket_generation: u64 = 0,
    proxy_connect: ?socks5.AsyncNegotiation = null,
    connecting: bool = false,
    connected: bool = false,
    last_used_ns: u64 = 0,
    response_reader: framed_dns.ResponseReader = .{},
    connection_reuse_total: u64 = 0,
    requests: framed_stream_queues.Requests,

    pub fn init(allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !*TcpAsyncDriver {
        if (config.protocol != .tcp) return error.UnsupportedProtocol;

        const self = try allocator.create(TcpAsyncDriver);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .config = config,
            .address = try dns_resolve.resolveAddressBlocking(config.address, config.port),
            .proxy_address = if (config.proxy) |proxy| try socks5.resolveProxyAddress(allocator, proxy) else null,
            .requests = try framed_stream_queues.Requests.init(allocator, config),
        };
        return self;
    }

    pub fn asDriver(self: *TcpAsyncDriver) async_driver.AsyncDriver {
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
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        self.config.socket_retirement = sink;
        if (self.proxy_connect) |*proxy_connect| proxy_connect.socket_retirement = sink;
    }

    fn submitImpl(ptr: *anyopaque, req: async_driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        if (req.dns_query.len < 2) return error.InvalidDnsPacket;

        if (self.connected and !self.idleExpired(compat_time.monotonicNs())) {
            self.connection_reuse_total +%= 1;
        }
        try self.requests.enqueue(req.token, req.dns_query, req.deadline_ns);
    }

    fn submitOwnedImpl(ptr: *anyopaque, req: async_driver.OwnedQueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        if (req.dns_query.len < 2) return error.InvalidDnsPacket;

        if (self.connected and !self.idleExpired(compat_time.monotonicNs())) {
            self.connection_reuse_total +%= 1;
        }
        try self.requests.enqueueOwned(req.token, req.dns_query, req.deadline_ns);
    }

    fn hasWorkImpl(ptr: *anyopaque) bool {
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.requests.completed.len != 0;
    }

    fn metricsImpl(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        const ready = self.connected and !self.idleExpired(compat_time.monotonicNs());
        return .{
            .connection_reuse_total = self.connection_reuse_total,
            .multiplexed_connection_active = self.connected or self.socket_fd != null or self.connecting,
            .multiplexed_connection_ready = ready,
            .multiplexed_peer_capacity_known = ready,
            .multiplexed_peer_stream_capacity = if (ready) framed_dns.STREAM_PIPELINE_DEPTH else 0,
        };
    }

    fn cancelImpl(ptr: *anyopaque, token: async_driver.QueryToken) void {
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));

        self.requests.cancel(token);
    }

    fn nextDeadlineNsImpl(ptr: *anyopaque) ?u64 {
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.requests.nextDeadline() orelse self.idleDeadline();
    }

    fn pollFdImpl(ptr: *anyopaque) ?async_driver.DriverFd {
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));

        var interest: async_driver.DriverInterest = .{};
        if (self.connecting) {
            if (self.proxy_connect) |*proxy_connect| {
                switch (proxy_connect.waitFor()) {
                    .read => interest.read = true,
                    .write => interest.write = true,
                    .none => interest.write = true,
                }
                return .{ .fd = proxy_connect.socketFd() orelse return null, .interest = interest };
            }
            interest.write = true;
            return .{ .fd = self.socket_fd orelse return null, .interest = interest };
        }

        const fd = self.socket_fd orelse return null;
        var next = self.requests.inflight.head;
        while (next) |active| : (next = active.pending_link.next) {
            if (active.send_off < active.framed_query.len) {
                interest.write = true;
            }
            if (active == self.requests.inflight.head.? and (active.response == null or active.response_off < active.response.?.len)) {
                interest.read = true;
            }
        }
        return .{ .fd = fd, .interest = interest };
    }

    fn onEventImpl(
        ptr: *anyopaque,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        try self.requests.drain(allocator, out);
        if (self.idleDeadline()) |deadline| if (now_ns >= deadline) self.closeSocket();
        const inspect_read = io_ready.readable or io_ready.terminal;
        const has_ready_io = inspect_read or io_ready.writable;
        if (inspect_read and self.requests.pending.len == 0) self.closeIdleIfPeerClosed();
        if (!has_ready_io) self.expireTimedOut(now_ns);
        const generation_before = self.socket_generation;
        self.maybeStartNext(now_ns) catch |err| {
            self.failActiveAndPending(err);
            try self.requests.drain(allocator, out);
            return;
        };
        // maybeStartNext may replace an idle socket after this turn's readiness
        // was collected for the old fd. Never apply stale readiness to the new
        // connect; it could be mistaken for connect completion.
        const connect_ready = if (self.socket_generation != generation_before) async_driver.DriverReady{} else io_ready;

        self.driveConnect(connect_ready.readable or connect_ready.terminal, connect_ready.writable, connect_ready.terminal) catch |err| {
            self.failActiveAndPending(err);
            try self.requests.drain(allocator, out);
            return;
        };
        if (self.connecting) {
            if (has_ready_io) self.expireTimedOut(now_ns);
            if (self.requests.pending.len == 0 and self.requests.inflight.len == 0) {
                self.closeSocket();
            }
            try self.requests.drain(allocator, out);
            return;
        }

        self.maybeStartNext(now_ns) catch |err| {
            self.failActiveAndPending(err);
            try self.requests.drain(allocator, out);
            return;
        };
        self.driveIo(now_ns, inspect_read) catch |err| {
            self.failActiveAndPending(err);
            try self.requests.drain(allocator, out);
            return;
        };
        if (has_ready_io) self.expireTimedOut(now_ns);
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

    fn maybeStartNext(self: *TcpAsyncDriver, now_ns: u64) !void {
        while (self.requests.inflight.len < framed_dns.STREAM_PIPELINE_DEPTH) {
            if (self.requests.pending.len == 0) {
                if (self.requests.inflight.len == 0 and (!self.connected or self.idleExpired(now_ns))) self.closeSocket();
                return;
            }

            if (self.connected and self.requests.inflight.len == 0) self.closeIdleIfPeerClosed();
            try self.ensureConnected();
            if (!self.connected) return;

            _ = try self.requests.moveNext();
        }
    }

    fn ensureConnected(self: *TcpAsyncDriver) !void {
        if (self.connected and self.socket_fd != null) return;
        if (self.connecting) return;
        self.closeSocket();

        if (self.config.proxy) |proxy| {
            self.proxy_connect = socks5.AsyncNegotiation.initResolved(proxy, self.address, self.proxy_address orelse return error.InvalidState);
            self.proxy_connect.?.socket_retirement = self.config.socket_retirement;
        } else {
            const fd = try compat_socket.socketNonBlockingCloseOnExec(
                self.address.family(),
                compat_socket.SOCK.STREAM,
                compat_socket.IPPROTO.TCP,
            );
            errdefer compat_socket.close(fd);
            compat_socket.connect(fd, self.address.sockaddrConst(), self.address.getOsSockLen()) catch |err| {
                if (err != error.WouldBlock and err != error.Interrupted) return err;
            };
            compat_socket.setTcpNoDelay(fd, true) catch {};
            self.socket_fd = fd;
            self.socket_generation +%= 1;
        }

        self.connecting = true;
        self.connected = false;
    }

    fn driveConnect(self: *TcpAsyncDriver, readable: bool, writable: bool, terminal: bool) !void {
        if (!self.connecting) return;

        const fd = if (self.proxy_connect) |*proxy_connect| blk: {
            switch (try proxy_connect.drive(readable, writable)) {
                .pending => return,
                .connected => {},
            }
            const connected_fd = try proxy_connect.takeSocket();
            proxy_connect.deinit();
            self.proxy_connect = null;
            self.socket_fd = connected_fd;
            self.socket_generation +%= 1;
            break :blk connected_fd;
        } else blk: {
            // A readable event on a connecting nonblocking socket is not a
            // completion signal; only writable or terminal is.
            if (!writable and !terminal) return;
            const direct_fd = self.socket_fd orelse return error.ProtocolHandlerNotInitialized;
            if (!try compat_net.connectCompleted(direct_fd)) {
                if (terminal) return error.ConnectFailed;
                return;
            }
            break :blk direct_fd;
        };

        compat_socket.setTcpNoDelay(fd, true) catch {};
        self.connecting = false;
        self.connected = true;
        self.last_used_ns = compat_time.monotonicNs();
        logger.debug(SCOPE, "TCP 连接已建立: upstream={s}:{d}", .{ self.config.address, self.config.port });
    }

    fn driveIo(self: *TcpAsyncDriver, now_ns: u64, readable: bool) !void {
        if (!self.connected) return;
        const fd = self.socket_fd orelse return;
        if (self.requests.inflight.len == 0) return;

        while (self.requests.inflight.len != 0) {
            var write_ctx = WriteContext{ .driver = self, .fd = fd, .now_ns = now_ns };
            _ = try framed_dns.flushInflightWrites(self.requests.inflight.head, &write_ctx, writeTcpBytes);

            if (self.requests.inflight.len == 0) break;
            const head = self.requests.inflight.head.?;
            if (head.send_off < head.framed_query.len) return;

            if (!readable and !self.response_reader.hasBuffered()) return;

            self.response_reader.readResponse(self.requests.objects.allocator, head, self, readResponseBytes) catch |err| {
                if (err == error.WouldBlock) return;
                return err;
            };

            self.last_used_ns = now_ns;
            try self.requests.completeResponse();
            if (self.requests.inflight.len == 0 and self.connected and self.idleExpired(now_ns)) self.closeSocket();
            try self.maybeStartNext(now_ns);
        }
    }

    const WriteContext = struct {
        driver: *TcpAsyncDriver,
        fd: compat_socket.socket_t,
        now_ns: u64,
    };

    fn writeTcpBytes(ctx: *WriteContext, bytes: []const u8) !framed_dns.WriteOutcome {
        while (true) {
            const n = compat_net.send(ctx.fd, bytes, 0) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => return .would_block_write,
                else => return err,
            };
            if (n == 0) return error.ConnectionClosed;
            ctx.driver.last_used_ns = ctx.now_ns;
            return .{ .wrote = n };
        }
    }

    fn readResponseBytes(self: *TcpAsyncDriver, buffer: []u8) !usize {
        while (true) {
            const count = compat_net.recv(self.socket_fd.?, buffer, 0) catch |err| switch (err) {
                error.Interrupted => continue,
                else => return err,
            };
            return count;
        }
    }

    fn closeIdleIfPeerClosed(self: *TcpAsyncDriver) void {
        if (!self.connected or self.requests.inflight.len != 0) return;
        const fd = self.socket_fd orelse return;
        if (self.response_reader.hasBuffered()) {
            self.closeSocket();
            return;
        }
        var scratch: [1]u8 = undefined;
        _ = compat_net.recv(fd, scratch[0..], compat_net.MSG.PEEK) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => return,
            else => {
                self.closeSocket();
                return;
            },
        };
        // 发查询前检测对端是否已关闭（FIN 或异常数据）；关闭后 ensureConnected 立即重连。
        self.closeSocket();
    }

    fn expireTimedOut(self: *TcpAsyncDriver, now_ns: u64) void {
        if (self.requests.expire(now_ns)) {
            self.failActiveAndPending(error.Timeout);
        }
    }

    fn failActiveAndPending(self: *TcpAsyncDriver, err: anyerror) void {
        logger.warn(SCOPE, "TCP 连接错误，所有请求失败: upstream={s}:{d} error={s}", .{ self.config.address, self.config.port, @errorName(err) });
        self.requests.failAll(err);
        self.closeSocket();
    }

    fn idleDeadline(self: *TcpAsyncDriver) ?u64 {
        if (!self.connected or self.requests.pending.len != 0 or self.requests.inflight.len != 0) return null;
        return self.last_used_ns +| reuse_limits.IDLE_TIMEOUT_NS;
    }

    fn idleExpired(self: *TcpAsyncDriver, now_ns: u64) bool {
        if (!self.connected) return true;
        const deadline = self.idleDeadline() orelse return false;
        return now_ns >= deadline;
    }

    fn closeSocket(self: *TcpAsyncDriver) void {
        self.response_reader.reset();
        const had_connection = self.socket_fd != null or self.proxy_connect != null;
        if (self.proxy_connect) |*proxy_connect| {
            proxy_connect.deinit();
            self.proxy_connect = null;
        }
        if (self.socket_fd) |fd| socket_retirement.close(self.config.socket_retirement, fd);
        if (had_connection) self.socket_generation +%= 1;
        self.socket_fd = null;
        self.connected = false;
        self.connecting = false;
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *TcpAsyncDriver = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn deinit(self: *TcpAsyncDriver) void {
        self.closeSocket();
        self.requests.deinit();
        self.allocator.destroy(self);
    }
};
