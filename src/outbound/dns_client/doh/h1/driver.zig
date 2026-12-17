// src/outbound/dns_client/doh/h1/driver.zig - DoH/HTTP1 异步 client driver

const std = @import("std");
const socket_retirement = @import("../../../../runtime/socket_retirement.zig");
const protocol = @import("../../protocol.zig");
const async_driver = @import("../../async_driver.zig");
const request_tracker = @import("../../async_request_tracker.zig");
const http1 = @import("client.zig");

pub const Doh1AsyncDriver = struct {
    allocator: std.mem.Allocator,
    client: http1.Doh1Client,
    connection_reuse_total: u64 = 0,
    requests: request_tracker.Records(request_tracker.Record),

    const RequestState = struct {
        token: async_driver.QueryToken,
        deadline_ns: u64,
        handle: *http1.Doh1Client.AsyncHandle,
        canceled: bool = false,
    };

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !*Doh1AsyncDriver {
        if (config.protocol != .doh1) return error.UnsupportedProtocol;

        const self = try allocator.create(Doh1AsyncDriver);
        errdefer allocator.destroy(self);

        var client = try http1.Doh1Client.init(io, allocator, config);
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

    pub fn asDriver(self: *Doh1AsyncDriver) async_driver.AsyncDriver {
        return .{
            .ptr = self,
            .vtable = &.{
                .bind_retirement = bindRetirementImpl,
                .submit = submitImpl,
                .cancel = cancelImpl,
                .has_work = hasWorkImpl,
                .next_deadline_ns = nextDeadlineNsImpl,
                .poll_fd = pollFdImpl,
                .on_event = onEventImpl,
                .on_timeout = onTimeoutImpl,
                .metrics = metricsImpl,
                .reset = resetImpl,
                .deinit = deinitImpl,
            },
        };
    }

    fn bindRetirementImpl(ptr: *anyopaque, sink: ?socket_retirement.Sink) void {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        self.client.config.socket_retirement = sink;
        if (self.client.proxy_connect) |*proxy_connect| proxy_connect.socket_retirement = sink;
    }

    fn submitImpl(ptr: *anyopaque, req: async_driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.client.isReadyForReuse()) {
            self.connection_reuse_total +%= 1;
        }

        const record = try self.requests.reserve();
        errdefer self.requests.releaseReserved(record);
        const handle = try self.client.submitAsync(req.dns_query);
        handle.token = req.token;
        request_tracker.registerReserved(self, record, RequestState{
            .token = req.token,
            .deadline_ns = req.deadline_ns,
            .handle = handle,
        });
    }

    fn metricsImpl(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        var snapshot = self.client.metricsSnapshot();
        snapshot.connection_reuse_total = self.connection_reuse_total;
        return snapshot;
    }

    pub fn drainReady(self: *Doh1AsyncDriver, now_ns: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) anyerror!void {
        while (true) {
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
                        out.appendAssumeCapacity(.{
                            .token = req.token,
                            .err = err,
                        });
                    },
                }
            }

            if (try request_tracker.expireTimedOutToResponses(self, now_ns, allocator, out)) {
                self.client.resetAfterRequestTimeout();
                continue;
            }
            break;
        }

        return;
    }

    fn cancelImpl(ptr: *anyopaque, token: async_driver.QueryToken) void {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        request_tracker.cancelByToken(self, token);
    }

    fn nextDeadlineNsImpl(ptr: *anyopaque) ?u64 {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        const request_deadline = self.requests.nextDeadline();
        var nearest: ?u64 = null;
        if (self.client.idleDeadline()) |client_deadline| nearest = client_deadline;
        if (request_deadline) |deadline| {
            if (nearest == null or deadline < nearest.?) nearest = deadline;
        }
        return nearest;
    }

    fn pollFdImpl(ptr: *anyopaque) ?async_driver.DriverFd {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        return self.client.pollFd();
    }

    fn hasWorkImpl(ptr: *anyopaque) bool {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        return self.client.readyCount() != 0;
    }

    fn shouldShortCircuitIdle(self: *Doh1AsyncDriver) bool {
        return self.requests.count == 0 and self.client.readyCount() == 0 and self.client.pollFd() == null and self.client.idleDeadline() == null;
    }

    fn onEventImpl(
        ptr: *anyopaque,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.shouldShortCircuitIdle()) return;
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
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        try self.drainReady(now_ns, allocator, out);
        if (!self.shouldShortCircuitIdle()) {
            self.client.drive(now_ns, false, false) catch |err| {
                try self.drainReady(now_ns, allocator, out);
                return err;
            };
            try self.drainReady(now_ns, allocator, out);
        }
        return;
    }

    fn resetImpl(ptr: *anyopaque) void {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        self.client.reset();
        self.requests.clear();
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *Doh1AsyncDriver = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn deinit(self: *Doh1AsyncDriver) void {
        request_tracker.cancelAll(self);
        self.requests.deinit();
        self.client.deinit();
        self.allocator.destroy(self);
    }
};
