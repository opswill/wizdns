// src/outbound/dns_client/doh/h2/driver.zig - DoH/HTTP2 异步 client driver

const std = @import("std");
const socket_retirement = @import("../../../../runtime/socket_retirement.zig");
const protocol = @import("../../protocol.zig");
const async_driver = @import("../../async_driver.zig");
const request_tracker = @import("../../async_request_tracker.zig");
const https = @import("client.zig");

pub const DohAsyncDriver = struct {
    allocator: std.mem.Allocator,
    client: https.DohClient,
    connection_reuse_total: u64 = 0,
    requests: request_tracker.Records(request_tracker.Record),

    const RequestState = struct {
        token: async_driver.QueryToken,
        handle: *https.DohClient.AsyncHandle,
        canceled: bool = false,
    };

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !*DohAsyncDriver {
        if (config.protocol != .doh2) return error.UnsupportedProtocol;

        const self = try allocator.create(DohAsyncDriver);
        errdefer allocator.destroy(self);

        var client = try https.DohClient.init(io, allocator, config);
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

    pub fn asDriver(self: *DohAsyncDriver) async_driver.AsyncDriver {
        return .{
            .ptr = self,
            .vtable = &.{
                .bind_retirement = bindRetirementImpl,
                .submit = submitImpl,
                .submit_owned = submitOwnedImpl,
                .cancel = cancelImpl,
                .next_deadline_ns = nextDeadlineNsImpl,
                .poll_fd = pollFdImpl,
                .has_work = hasWorkImpl,
                .on_event = onEventImpl,
                .on_timeout = onTimeoutImpl,
                .metrics = metricsImpl,
                .reset = resetImpl,
                .deinit = deinitImpl,
            },
        };
    }

    fn bindRetirementImpl(ptr: *anyopaque, sink: ?socket_retirement.Sink) void {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        self.client.config.socket_retirement = sink;
        if (self.client.proxy_connect) |*proxy_connect| proxy_connect.socket_retirement = sink;
    }

    fn submitImpl(ptr: *anyopaque, req: async_driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.client.connected and !self.client.idleExpiredForMetrics()) {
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

    fn submitOwnedImpl(ptr: *anyopaque, req: async_driver.OwnedQueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.client.connected and !self.client.idleExpiredForMetrics()) {
            self.connection_reuse_total +%= 1;
        }

        const record = try self.requests.reserve();
        errdefer self.requests.releaseReserved(record);
        const handle = try self.client.submitOwnedAsync(req.dns_query, req.deadline_ns);
        handle.token = req.token;
        request_tracker.registerReserved(self, record, RequestState{
            .token = req.token,
            .handle = handle,
        });
    }

    fn metricsImpl(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        var snapshot = self.client.metricsSnapshot();
        snapshot.connection_reuse_total = self.connection_reuse_total;
        return snapshot;
    }

    pub fn drainReady(self: *DohAsyncDriver, now_ns: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) anyerror!void {
        _ = now_ns;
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

        return;
    }

    fn cancelImpl(ptr: *anyopaque, token: async_driver.QueryToken) void {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        request_tracker.cancelByToken(self, token);
    }

    fn nextDeadlineNsImpl(ptr: *anyopaque) ?u64 {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.client.nextDeadlineNs();
    }

    fn hasWorkImpl(ptr: *anyopaque) bool {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.client.hasWork();
    }

    fn pollFdImpl(ptr: *anyopaque) ?async_driver.DriverFd {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.client.pollFd();
    }

    fn onEventImpl(
        ptr: *anyopaque,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        self.client.drive(now_ns, io_ready.readable or io_ready.terminal, io_ready.writable) catch |err| {
            try self.drainReady(now_ns, allocator, out);
            return err;
        };
        return self.drainReady(now_ns, allocator, out);
    }

    fn onTimeoutImpl(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        try self.drainReady(now_ns, allocator, out);
        self.client.drive(now_ns, false, false) catch |err| {
            try self.drainReady(now_ns, allocator, out);
            return err;
        };
        try self.drainReady(now_ns, allocator, out);
        return;
    }

    fn resetImpl(ptr: *anyopaque) void {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        self.client.reset();
        self.requests.clear();
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *DohAsyncDriver = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn deinit(self: *DohAsyncDriver) void {
        request_tracker.cancelAll(self);
        self.requests.deinit();
        self.client.deinit();
        self.allocator.destroy(self);
    }
};
