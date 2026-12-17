// Bounded owner-thread UDP response backlog with concurrent metrics snapshots.
const std = @import("std");
const platform = @import("../../platform/mod.zig");
const logger = @import("../../observability/logger.zig");
const runtime_metrics = @import("../../runtime/metrics.zig");
const listener_utils = @import("../../runtime/listener/mod.zig");
const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;
const SCOPE = "listener.udp";
pub const packet_capacity: usize = 4096;
const MAX_UDP_PACKET_BYTES = packet_capacity;

const QueuedUdpResponse = struct {
    client_addr: compat_socket.sockaddr_storage,
    client_len: compat_socket.socklen_t,
    request_id: [8]u8,
    len: usize,
    body: [MAX_UDP_PACKET_BYTES]u8 = undefined,
};

pub const Queue = struct {
    items: []QueuedUdpResponse,
    head: usize = 0,
    count: usize = 0,
    published_depth: std.atomic.Value(usize) = .init(0),
    peak: std.atomic.Value(usize) = .init(0),
    dropped_total: std.atomic.Value(usize) = .init(0),

    pub fn init(allocator: std.mem.Allocator, limit: usize) !Queue {
        return .{ .items = try allocator.alloc(QueuedUdpResponse, limit) };
    }

    /// The owner must detach the metrics collector before releasing queue storage.
    pub fn deinit(self: *Queue, allocator: std.mem.Allocator) void {
        allocator.free(self.items);
        self.* = undefined;
    }

    /// Owner only; only snapshot may run concurrently with queue mutations.
    pub fn hasPending(self: *const Queue) bool {
        return self.count != 0;
    }

    /// Fields are individually coherent; no queue storage is read by the collector.
    pub fn snapshot(self: *const Queue) runtime_metrics.QueueMetrics {
        return .{
            .depth = self.published_depth.load(.monotonic),
            .peak = self.peak.load(.monotonic),
            .dropped = self.dropped_total.load(.monotonic),
            .max_len = self.items.len,
        };
    }

    pub const Response = struct {
        addr: *const compat_socket.sockaddr_storage,
        len: compat_socket.socklen_t,
        id: *const [8]u8,
        body: []const u8,
    };

    pub fn sendOrQueue(self: *Queue, sock: compat_socket.socket_t, addr: *const compat_socket.sockaddr_storage, len: compat_socket.socklen_t, id: *const [8]u8, body: []const u8) void {
        self.sendBatch(sock, &.{.{ .addr = addr, .len = len, .id = id, .body = body }});
    }

    /// Borrow until send returns, copying only the unsent suffix on backpressure.
    pub fn sendBatch(self: *Queue, sock: compat_socket.socket_t, responses: []const Response) void {
        var batch: [compat_net.max_mmsg_batch]compat_net.SendMsgBatchItem = undefined;
        std.debug.assert(responses.len <= batch.len);
        var sent: usize = 0;
        if (!self.hasPending()) {
            const debug_log = logger.wouldLog(.debug);
            for (responses, 0..) |r, i| {
                if (debug_log) logger.debugWithId(SCOPE, r.id, "发送响应: protocol=udp bytes={d}", .{r.body.len});
                batch[i] = .{ .buffer = r.body, .addr = @ptrCast(r.addr), .addrlen = r.len };
            }
            while (sent < responses.len) {
                const n = compat_net.sendmmsgToBatch(sock, batch[sent..responses.len], 0) catch |err| {
                    if (err == error.WouldBlock) break;
                    const r = responses[sent];
                    logSendError(r.addr, r.len, r.id, err);
                    sent += 1;
                    continue;
                };
                if (n == 0) break;
                for (responses[sent..][0..n], batch[sent..][0..n]) |r, item| {
                    if (item.len != r.body.len) logSendError(r.addr, r.len, r.id, error.ShortWrite);
                }
                sent += n;
            }
        }
        for (responses[sent..]) |r| self.enqueue(r.addr, r.len, r.id, r.body);
    }

    pub fn flush(self: *Queue, sock: compat_socket.socket_t) bool {
        defer self.published_depth.store(self.count, .monotonic);
        var remaining: usize = 64;
        while (self.hasPending() and remaining != 0) {
            var batch: [compat_net.max_mmsg_batch]compat_net.SendMsgBatchItem = undefined;
            const batch_len = @min(remaining, @min(batch.len, self.count));
            for (batch[0..batch_len], 0..) |*item, i| {
                const queued = &self.items[self.index(i)];
                item.* = .{
                    .buffer = queued.body[0..queued.len],
                    .addr = @ptrCast(&queued.client_addr),
                    .addrlen = queued.client_len,
                };
            }

            const sent_count = compat_net.sendmmsgToBatch(sock, batch[0..batch_len], 0) catch |err| {
                if (err == error.WouldBlock) break;
                const queued = &self.items[self.head];
                logSendError(&queued.client_addr, queued.client_len, &queued.request_id, err);
                self.consume(1);
                remaining -= 1;
                continue;
            };
            if (sent_count == 0) break;

            for (batch[0..sent_count], 0..) |item, i| {
                const queued = &self.items[self.index(i)];
                if (item.len != queued.len) {
                    logSendError(&queued.client_addr, queued.client_len, &queued.request_id, error.ShortWrite);
                }
            }
            self.consume(sent_count);
            remaining -= sent_count;
            // A partial batch can hide a packet error; continue until WouldBlock or budget exhaustion.
        }

        return remaining == 0 and self.hasPending();
    }

    fn enqueue(
        self: *Queue,
        client_addr: *const compat_socket.sockaddr_storage,
        client_len: compat_socket.socklen_t,
        request_id: *const [8]u8,
        body: []const u8,
    ) void {
        if (body.len > MAX_UDP_PACKET_BYTES) {
            self.dropped_total.store(self.dropped_total.load(.monotonic) + 1, .monotonic);
            logger.warnWithId(SCOPE, request_id, "UDP 响应过大，无法入队: protocol=udp bytes={d} max={d}", .{ body.len, MAX_UDP_PACKET_BYTES });
            return;
        }

        if (self.count == self.items.len) {
            self.dropped_total.store(self.dropped_total.load(.monotonic) + 1, .monotonic);
            logger.debugWithId(SCOPE, request_id, "UDP 响应队列已满，丢弃响应: protocol=udp queued={d} limit={d} dropped={d}", .{ self.count, self.items.len, self.dropped_total.load(.monotonic) });
            return;
        }

        const entry = &self.items[self.index(self.count)];
        entry.* = .{
            .client_addr = client_addr.*,
            .client_len = client_len,
            .request_id = request_id.*,
            .len = body.len,
        };
        @memcpy(entry.body[0..body.len], body);
        self.count += 1;
        if (self.count > self.peak.load(.monotonic)) self.peak.store(self.count, .monotonic);
        self.published_depth.store(self.count, .monotonic);
        logger.debugWithId(SCOPE, request_id, "UDP 发送缓冲区回压，响应已入队: protocol=udp queued={d} limit={d}", .{ self.count, self.items.len });
    }

    fn index(self: *const Queue, offset: usize) usize {
        const until_end = self.items.len - self.head;
        return if (offset < until_end) self.head + offset else offset - until_end;
    }

    fn consume(self: *Queue, count: usize) void {
        self.head = self.index(count);
        self.count -= count;
    }
};

fn logSendError(
    client_addr: *const compat_socket.sockaddr_storage,
    client_len: compat_socket.socklen_t,
    request_id: *const [8]u8,
    err: anyerror,
) void {
    const source_addr: dns_resolve.Address = .{ .storage = client_addr.*, .len = client_len };
    var peer_addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
    const peer_addr_str = listener_utils.peer_log.formatAddressText(&peer_addr_buf, &source_addr);
    logger.errWithId(SCOPE, request_id, "发送响应失败: protocol=udp peer={s} error={s}", .{ peer_addr_str, @errorName(err) });
}
