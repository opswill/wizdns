// UDP upstream async client driver.

const std = @import("std");
const retirement = @import("../../../runtime/socket_retirement.zig");
const protocol = @import("../protocol.zig");
const async_driver = @import("../async_driver.zig");
const platform = @import("../../../platform/mod.zig");
const logger = @import("../../../observability/logger.zig");
const udp_socket = @import("socket.zig");
const udp_requests = @import("request_store.zig");
const udp_state = @import("state.zig");
const reuse_limits = @import("../reuse_limits.zig");
const socks5 = @import("../../../transport/socks5/mod.zig");
const packet = @import("../../../wire/dns/mod.zig");

const SCOPE = "outbound.dns_client.udp";
const compat_net = platform.compat.net;
const compat_time = platform.compat.time;
const dns_resolve = platform.compat.dns_resolve;

const UDP_RECV_BATCH: usize = compat_net.max_mmsg_batch;

pub const UdpAsyncDriver = struct {
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
    address: dns_resolve.Address,
    proxy_address: ?dns_resolve.Address = null,

    connection: udp_socket.Connection = .{},
    stop: bool = false,
    last_used_ns: u64 = 0,
    has_pending_read: bool = false,
    has_pending_send: bool = false,
    sent_packets_total: u64 = 0,
    recv_packets_total: u64 = 0,
    send_would_block_total: u64 = 0,
    discarded_responses_total: u64 = 0,
    recv_bufs: ?[]u8 = null,

    requests: udp_requests.Requests,

    pub fn init(allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !*UdpAsyncDriver {
        if (config.protocol != .udp) return error.UnsupportedProtocol;

        var requests = try udp_requests.Requests.init(allocator, config);
        errdefer requests.deinit();
        const self = try allocator.create(UdpAsyncDriver);
        errdefer allocator.destroy(self);
        const addr = try dns_resolve.resolveAddressBlocking(config.address, config.port);
        const proxy_addr = if (config.proxy) |proxy| try socks5.resolveProxyAddress(allocator, proxy) else null;

        self.* = .{
            .allocator = allocator,
            .config = config,
            .address = addr,
            .proxy_address = proxy_addr,
            .requests = requests,
        };
        return self;
    }

    pub fn asDriver(self: *UdpAsyncDriver) async_driver.AsyncDriver {
        return .{
            .ptr = self,
            .vtable = &.{
                .submit = submitImpl,
                .submit_owned = submitOwnedImpl,
                .cancel = cancelImpl,
                .next_deadline_ns = nextDeadlineNsImpl,
                .poll_fd = pollFdImpl,
                .has_work = hasWorkImpl,
                .on_event = onEventImpl,
                .on_timeout = onTimeoutImpl,
                .metrics = metricsImpl,
                .deinit = deinitImpl,
                .bind_retirement = bindRetirementImpl,
            },
        };
    }

    fn hasWorkImpl(ptr: *anyopaque) bool {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        return !self.stop and (self.has_pending_read or self.has_pending_send);
    }

    fn metricsImpl(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.stop) return .{};
        return .{
            .multiplexed_connection_active = true,
            .multiplexed_connection_ready = true,
            .multiplexed_peer_capacity_known = true,
            .multiplexed_peer_stream_capacity = udp_state.INTERNAL_ID_CAPACITY,
        };
    }

    fn bindRetirementImpl(ptr: *anyopaque, sink: ?retirement.Sink) void {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        self.config.socket_retirement = sink;
        self.connection.socket_retirement = sink;
        if (self.connection.proxy_assoc) |*assoc| assoc.bindRetirement(sink);
    }

    fn submitImpl(ptr: *anyopaque, req: async_driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.stop) return error.Stopping;
        if (req.dns_query.len < 2) return error.InvalidDnsPacket;
        if (req.dns_query.len > packet.framing.MAX_PAYLOAD_BYTES) return error.QueryTooLarge;

        try self.requests.submit(req);
    }

    fn submitOwnedImpl(ptr: *anyopaque, req: async_driver.OwnedQueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.stop) return error.Stopping;
        if (req.dns_query.len < 2) return error.InvalidDnsPacket;
        if (req.dns_query.len > packet.framing.MAX_PAYLOAD_BYTES) return error.QueryTooLarge;

        try self.requests.submitOwned(req.borrow(), req.dns_query);
    }

    fn cancelImpl(ptr: *anyopaque, token: async_driver.QueryToken) void {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        self.requests.cancel(token, compat_time.monotonicNs());
    }

    fn idleDeadline(self: *const UdpAsyncDriver) ?u64 {
        if (!self.connection.connected or self.requests.live_count != 0 or self.last_used_ns == 0) return null;
        return self.last_used_ns +| reuse_limits.IDLE_TIMEOUT_NS;
    }

    fn nextDeadlineNsImpl(ptr: *anyopaque) ?u64 {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        var nearest = self.requests.nextDeadline();
        if (self.connection.proxy_assoc) |assoc| {
            if (assoc.setup_deadline_ns) |deadline| {
                nearest = if (nearest) |cur| @min(cur, deadline) else deadline;
            }
        }
        if (self.idleDeadline()) |deadline| {
            nearest = if (nearest) |cur| @min(cur, deadline) else deadline;
        }
        return nearest;
    }

    fn pollFdImpl(ptr: *anyopaque) ?async_driver.DriverFd {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.stop) return null;
        if (self.connection.proxy_assoc) |*assoc| {
            if (assoc.setup) |*setup| return .{
                .fd = assoc.control_fd,
                .interest = .{ .read = setup.waitFor() == .read, .write = setup.waitFor() == .write },
            };
        }
        const fd = self.connection.socket_fd orelse return null;
        return .{
            .fd = fd,
            .read_watch_fd = if (self.connection.proxy_assoc) |assoc| assoc.control_fd else null,
            .interest = .{
                .read = self.requests.live_count != 0,
                .write = self.requests.live_count != 0 and self.requests.send_queue.len != 0,
            },
        };
    }

    fn onEventImpl(
        ptr: *anyopaque,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.stop) return;
        const resume_read = self.has_pending_read;
        const resume_send = self.has_pending_send;
        self.has_pending_read = false;
        self.has_pending_send = false;
        const inspect_read = io_ready.readable or io_ready.terminal or resume_read;
        defer self.closeAbandonedSetup();

        if (self.idleDeadline()) |deadline| {
            if (now_ns >= deadline) self.closeSocket();
        }
        if (self.requests.live_count == 0) {
            if (self.connection.proxy_assoc) |*assoc| {
                if (io_ready.terminal) {
                    self.closeSocket();
                } else if (assoc.setup == null and io_ready.auxiliary) {
                    assoc.checkControl() catch self.closeSocket();
                }
            } else if (inspect_read) {
                self.closeSocket();
            }
            try self.requests.expire(now_ns, allocator, out);
            return;
        }

        if (self.connection.socket_fd == null and self.connection.proxy_assoc == null) {
            try self.requests.expire(now_ns, allocator, out);
            if (self.requests.live_count == 0) {
                return;
            }
        }

        self.ensureConnected(now_ns) catch |err| {
            try self.failAll(err, allocator, out);
            return;
        };

        if (self.connection.proxy_assoc) |*assoc| {
            const ready = assoc.driveSetup(now_ns, io_ready.readable or io_ready.terminal, io_ready.writable) catch |err| {
                try self.failAll(err, allocator, out);
                return;
            };
            if (ready and (io_ready.auxiliary or io_ready.terminal)) assoc.checkControl() catch |err| {
                try self.failAll(err, allocator, out);
                return;
            };
            if (!ready) {
                try self.requests.expire(now_ns, allocator, out);
                return;
            }
        }

        if (inspect_read) {
            try self.drainSocket(now_ns, allocator, out);
        }
        if (io_ready.writable or resume_send or self.requests.send_queue.len != 0) {
            try self.flushSendQueue(now_ns, allocator, out);
        }
        const out_before = out.items.len;
        const head_sent = if (self.requests.deadlines.peek()) |req| req.sent else false;
        try self.requests.expire(now_ns, allocator, out);
        if (out.items.len > out_before) {
            for (out.items[out_before..]) |resp| {
                const err = resp.err orelse continue;
                if (err == error.Timeout) {
                    logger.warn(SCOPE, "UDP 请求超时诊断: upstream={s}:{d} head_sent={any} sent_total={d} recv_total={d} discarded={d} send_would_block={d} send_queue={d} live={d} connected={any} has_fd={any} io_read={any} io_write={any} io_term={any}", .{
                        self.config.address,
                        self.config.port,
                        head_sent,
                        self.sent_packets_total,
                        self.recv_packets_total,
                        self.discarded_responses_total,
                        self.send_would_block_total,
                        self.requests.send_queue.len,
                        self.requests.live_count,
                        self.connection.connected,
                        self.connection.socket_fd != null,
                        io_ready.readable,
                        io_ready.writable,
                        io_ready.terminal,
                    });
                    break;
                }
            }
        }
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

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *UdpAsyncDriver = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn ensureConnected(self: *UdpAsyncDriver, now_ns: u64) !void {
        const was_connected = self.connection.connected and self.connection.socket_fd != null;
        try self.connection.ensureConnected(self.allocator, self.config, self.address, self.proxy_address, SCOPE);
        if (!was_connected) self.last_used_ns = now_ns;
    }

    fn closeAbandonedSetup(self: *UdpAsyncDriver) void {
        if (self.requests.live_count != 0) return;
        if (self.connection.proxy_assoc) |assoc| {
            if (assoc.setup != null) self.closeSocket();
        }
    }

    fn closeSocket(self: *UdpAsyncDriver) void {
        self.connection.close();
        self.has_pending_read = false;
        self.has_pending_send = false;
        self.last_used_ns = 0;
        // Reopening binds a fresh ephemeral port, so previous-socket TXID tombstones are obsolete.
        self.requests.clearTombstones();
    }

    fn flushSendQueue(
        self: *UdpAsyncDriver,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) !void {
        const sock = self.connection.socket_fd orelse return;
        if (self.connection.proxy_assoc) |*assoc| {
            return self.flushProxySendQueue(assoc, now_ns, allocator, out);
        }
        return self.flushDirectSendQueue(sock, now_ns, allocator, out);
    }

    fn flushProxySendQueue(
        self: *UdpAsyncDriver,
        assoc: *socks5.UdpAssociate,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) !void {
        while (self.requests.send_queue.head) |req| {
            if (now_ns >= req.deadline_ns.?) {
                try self.requests.appendTimeout(req, now_ns, allocator, out);
                continue;
            }
            assoc.sendPayloadNoWait(req.dns_query) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => {
                    self.send_would_block_total += 1;
                    break;
                },
                else => {
                    try self.failAll(err, allocator, out);
                    return;
                },
            };
            self.requests.markSent(req);
            self.sent_packets_total += 1;
            self.last_used_ns = now_ns;
        }

        return;
    }

    fn flushDirectSendQueue(
        self: *UdpAsyncDriver,
        sock: compat_net.socket_t,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) !void {
        while (self.requests.send_queue.len != 0) {
            var batch: [compat_net.max_mmsg_batch]compat_net.SendMsgConnectedBatchItem = undefined;
            var requests: [compat_net.max_mmsg_batch]*udp_state.RequestState = undefined;
            var batch_len: usize = 0;
            var next = self.requests.send_queue.head;
            while (next) |req| {
                if (batch_len == batch.len) break;
                if (now_ns >= req.deadline_ns.?) {
                    if (batch_len != 0) break;
                    try self.requests.appendTimeout(req, now_ns, allocator, out);
                    next = self.requests.send_queue.head;
                    continue;
                }
                batch[batch_len] = .{ .buffer = req.dns_query };
                requests[batch_len] = req;
                batch_len += 1;
                next = req.send_link.next;
            }
            if (batch_len == 0) break;
            const sent_count = compat_net.sendmmsgConnectedBatch(sock, batch[0..batch_len], 0) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => {
                    self.send_would_block_total += 1;
                    break;
                },
                else => {
                    try self.failAll(err, allocator, out);
                    return;
                },
            };
            if (sent_count == 0) break;
            for (batch[0..sent_count], 0..) |item, i| {
                if (item.len != item.buffer.len) {
                    try self.failAll(error.ShortWrite, allocator, out);
                    return;
                }
                self.requests.markSent(requests[i]);
                self.sent_packets_total += 1;
            }
            self.last_used_ns = now_ns;
            if (sent_count < batch_len) {
                self.has_pending_send = true;
                break;
            }
        }

        return;
    }

    fn ensureRecvBufs(self: *UdpAsyncDriver) ![]u8 {
        if (self.recv_bufs) |buf| return buf;
        const buf = try self.allocator.alloc(u8, UDP_RECV_BATCH * packet.framing.MAX_PAYLOAD_BYTES);
        self.recv_bufs = buf;
        return buf;
    }

    fn drainSocket(
        self: *UdpAsyncDriver,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) !void {
        const sock = self.connection.socket_fd orelse return;
        const recv_storage = try self.ensureRecvBufs();
        // Bound receive work by admitted queries, including late datagrams for
        // canceled IDs (tombstoned so they cannot exhaust the live query budget).
        var remaining: usize = @max(self.requests.ids.count, 1);

        if (self.connection.proxy_assoc) |*assoc| {
            const response_buf = recv_storage[0..packet.framing.MAX_PAYLOAD_BYTES];
            while (remaining != 0) {
                try out.ensureUnusedCapacity(allocator, 1);
                const n = assoc.recvPayloadNoWait(response_buf) catch |err| switch (err) {
                    error.Interrupted => continue,
                    error.WouldBlock => return,
                    else => {
                        if (socks5.isDiscardableUdpError(err)) {
                            self.recv_packets_total += 1;
                            self.discarded_responses_total += 1;
                            remaining -= 1;
                            continue;
                        }
                        return self.failAll(err, allocator, out);
                    },
                };

                remaining -= 1;
                self.recv_packets_total += 1;
                self.last_used_ns = now_ns;
                self.completeResponse(response_buf[0..n], allocator, out);
            }
            self.has_pending_read = self.requests.live_count != 0;
            return;
        }

        var items: [UDP_RECV_BATCH]compat_net.RecvMsgBatchItem = undefined;
        while (remaining != 0) {
            const batch = items[0..@min(items.len, remaining)];
            // A consumed datagram cannot be recovered if growing the completion list fails.
            try out.ensureUnusedCapacity(allocator, @min(batch.len, self.requests.live_count));
            for (batch, 0..) |*item, i| {
                const start = i * packet.framing.MAX_PAYLOAD_BYTES;
                item.* = .{ .buffer = recv_storage[start .. start + packet.framing.MAX_PAYLOAD_BYTES] };
            }

            const count = compat_net.recvmmsgBatch(sock, batch, 0) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => return,
                error.MessageTooLarge => {
                    self.recv_packets_total += 1;
                    self.discarded_responses_total += 1;
                    remaining -= 1;
                    continue;
                },
                else => return self.failAll(err, allocator, out),
            };
            if (count == 0) return;
            remaining -= count;
            self.recv_packets_total += count;
            self.last_used_ns = now_ns;

            for (items[0..count]) |item| {
                if (item.truncated) {
                    self.discarded_responses_total += 1;
                    continue;
                }
                self.completeResponse(item.buffer[0..item.len], allocator, out);
            }
        }
        self.has_pending_read = self.requests.live_count != 0;
    }

    inline fn completeResponse(
        self: *UdpAsyncDriver,
        response: []const u8,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) void {
        const internal_id = packet.transaction_id.read(response) catch {
            self.discarded_responses_total += 1;
            return;
        };
        const pending = self.requests.findById(internal_id) orelse {
            self.discarded_responses_total += 1;
            return;
        };
        // Read readiness may precede the first send of a newly assigned ID.
        if (!pending.sent) {
            self.discarded_responses_total += 1;
            return;
        }
        var expectation = pending.expectation orelse {
            self.discarded_responses_total += 1;
            return;
        };
        const inspection = packet.response_validation.inspect(response, expectation) catch {
            self.discarded_responses_total += 1;
            return;
        };
        const req = self.requests.removeRecord(pending);
        defer req.query_allocator.free(req.dns_query);

        const body = allocator.alloc(u8, response.len) catch {
            out.appendAssumeCapacity(.{
                .token = req.query_token,
                .err = error.OutOfMemory,
            });
            return;
        };
        @memcpy(body, response);
        packet.transaction_id.writeAssumeCapacity(body, req.original_id);
        expectation.id = req.original_id;
        out.appendAssumeCapacity(.{
            .token = req.query_token,
            .body = async_driver.ResponseBody.allocatorOwned(allocator, body),
            .validated = .{ .packet = body, .expectation = expectation, .effective_rcode = inspection.effective_rcode, .layout = inspection.layout },
        });
    }

    fn failAll(
        self: *UdpAsyncDriver,
        err: anyerror,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) !void {
        self.closeSocket();
        logger.warn(SCOPE, "UDP socket 错误，所有飞行请求失败: upstream={s}:{d} error={s}", .{ self.config.address, self.config.port, @errorName(err) });
        try self.requests.failAll(err, allocator, out);
    }

    fn deinit(self: *UdpAsyncDriver) void {
        self.stop = true;
        self.closeSocket();

        self.requests.deinit();
        if (self.recv_bufs) |buf| self.allocator.free(buf);
        self.allocator.destroy(self);
    }
};
