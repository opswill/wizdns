// src/outbound/dns_client/doq/async_driver.zig - DoQ 异步 client driver

const std = @import("std");
const retirement = @import("../../../runtime/socket_retirement.zig");
const protocol = @import("../protocol.zig");
const async_driver = @import("../async_driver.zig");
const request_tracker = @import("../async_request_tracker.zig");
const quic_async_driver_core = @import("../quic/async_driver_core.zig");
const quic = @import("client.zig");

pub const DoqAsyncDriver = struct {
    allocator: std.mem.Allocator,
    client: quic.DoqClient,
    connection_reuse_total: u64 = 0,
    requests: request_tracker.Records(request_tracker.Record),

    const RequestState = struct {
        token: async_driver.QueryToken,
        handle: *quic.DoqClient.AsyncHandle,
        canceled: bool = false,
    };

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !*DoqAsyncDriver {
        if (config.protocol != .doq) return error.UnsupportedProtocol;

        const self = try allocator.create(DoqAsyncDriver);
        errdefer allocator.destroy(self);

        var client = try quic.DoqClient.init(io, allocator, config);
        errdefer client.deinit();
        const requests = if (config.request_storage) |storage|
            request_tracker.Records(request_tracker.Record).initShared(storage)
        else
            try request_tracker.Records(request_tracker.Record).initOwned(allocator, client.objects.slots.len);

        self.* = .{
            .allocator = allocator,
            .client = client,
            .requests = requests,
        };
        return self;
    }

    pub fn asDriver(self: *DoqAsyncDriver) async_driver.AsyncDriver {
        return .{
            .ptr = self,
            .vtable = &.{
                .submit = submitImpl,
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

    fn bindRetirementImpl(ptr: *anyopaque, sink: ?retirement.Sink) void {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        self.client.config.socket_retirement = sink;
        if (self.client.conn) |conn| {
            conn.socket_retirement = sink;
            if (conn.proxy_assoc) |*assoc| assoc.bindRetirement(sink);
        }
    }

    fn submitImpl(ptr: *anyopaque, req: async_driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.client.conn != null and !self.client.idleExpiredForMetrics()) {
            self.connection_reuse_total +%= 1;
        }

        const record = try self.requests.reserve();
        errdefer self.requests.releaseReserved(record);
        const handle = try self.client.submitAsync(req.dns_query, req.deadline_ns);
        handle.token = req.token;
        request_tracker.registerReserved(self, record, RequestState{
            .token = req.token,
            .handle = handle,
        });
    }

    fn metricsImpl(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        var snapshot = self.client.metricsSnapshot();
        snapshot.connection_reuse_total = self.connection_reuse_total;
        return snapshot;
    }

    pub fn drainReady(self: *DoqAsyncDriver, now_ns: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) anyerror!void {
        while (self.client.readyCount() != 0) {
            try out.ensureUnusedCapacity(allocator, 1);
            const ready = (try self.client.takeReadyResult(allocator)) orelse break;
            const req = self.requests.remove(ready.token) orelse {
                request_tracker.discardUntrackedResult(allocator, ready.result);
                continue;
            };
            switch (ready.result) {
                .ready => |body| {
                    out.appendAssumeCapacity(.{
                        .token = req.token,
                        .body = async_driver.ResponseBody.allocatorOwned(allocator, body),
                    });
                },
                .failed => |err| {
                    const result_err = if (req.canceled and err == error.ConnectionClosed) error.Timeout else err;
                    out.appendAssumeCapacity(.{
                        .token = req.token,
                        .err = result_err,
                    });
                },
            }
        }

        if (self.requests.count == 0) _ = self.client.closeIdleConnectionIfQuiescent(now_ns);

        return;
    }

    fn cancelImpl(ptr: *anyopaque, token: async_driver.QueryToken) void {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        request_tracker.cancelByToken(self, token);
    }

    fn hasWorkImpl(ptr: *anyopaque) bool {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.client.hasWork();
    }

    fn nextDeadlineNsImpl(ptr: *anyopaque) ?u64 {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        return quic_async_driver_core.nextDeadlineNs(self);
    }

    fn pollFdImpl(ptr: *anyopaque) ?async_driver.DriverFd {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.client.pollFd();
    }

    fn onEventImpl(
        ptr: *anyopaque,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        return quic_async_driver_core.onEvent(self, now_ns, io_ready, allocator, out);
    }

    fn onTimeoutImpl(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        return quic_async_driver_core.onTimeout(self, now_ns, allocator, out);
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *DoqAsyncDriver = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn deinit(self: *DoqAsyncDriver) void {
        quic_async_driver_core.deinit(self);
    }
};
