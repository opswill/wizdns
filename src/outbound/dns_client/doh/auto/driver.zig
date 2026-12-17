// DoH auto protocol selection async client driver.

const std = @import("std");
const protocol = @import("../../protocol.zig");
const async_driver = @import("../../async_driver.zig");
const logger = @import("../../../../observability/logger.zig");
const doh_auto_candidates = @import("candidates.zig");
const doh_auto_requests = @import("requests.zig");

const Doh1AsyncDriver = @import("../h1/driver.zig").Doh1AsyncDriver;
const Doh2AsyncDriver = @import("../h2/driver.zig").DohAsyncDriver;
const Doh3AsyncDriver = @import("../h3/async_driver.zig").Doh3AsyncDriver;

const SCOPE = "outbound.dns_client.doh_auto";
const Candidate = doh_auto_candidates.Candidate;
const Requests = doh_auto_requests.Requests;

pub const DohAutoAsyncDriver = struct {
    allocator: std.mem.Allocator,
    address: []const u8,
    port: u16,
    candidates: []Candidate,
    current_candidate_index: usize = 0,
    candidate_confirmed: bool = false,
    inner: ?async_driver.AsyncDriver = null,
    requests: Requests,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !*DohAutoAsyncDriver {
        if (config.protocol != .doh) return error.UnsupportedProtocol;
        if (config.negotiation_storage == null and config.request_objects == null and config.request_capacity == 0) return error.InvalidCapacity;

        const self = try allocator.create(DohAutoAsyncDriver);
        errdefer allocator.destroy(self);

        const candidates = try doh_auto_candidates.build(allocator, config);
        errdefer doh_auto_candidates.deinit(allocator, candidates);
        for (candidates) |*candidate| {
            candidate.driver = try createCandidateDriver(io, allocator, try doh_auto_candidates.protocolConfig(config, candidate.*));
        }
        const requests = if (config.negotiation_storage) |storage|
            Requests.initShared(storage)
        else
            try Requests.initOwned(allocator, if (config.request_objects) |objects| objects.slots.len else config.request_capacity);
        self.* = .{
            .allocator = allocator,
            .address = config.address,
            .port = config.port,
            .candidates = candidates,
            .requests = requests,
        };
        return self;
    }

    pub fn asDriver(self: *DohAutoAsyncDriver) async_driver.AsyncDriver {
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

    fn bindRetirementImpl(ptr: *anyopaque, sink: ?@import("../../../../runtime/socket_retirement.zig").Sink) void {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));
        for (self.candidates) |candidate| candidate.driver.?.bindRetirement(sink) catch unreachable;
    }

    fn submitOwnedImpl(ptr: *anyopaque, req: async_driver.OwnedQueryRequest, allocator: std.mem.Allocator) anyerror!void {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.fixedInnerReady()) {
            const driver = self.inner orelse return error.ProtocolHandlerNotInitialized;
            var owned = req;
            try driver.submitOwned(&owned, allocator);
            if (owned.dns_query.len != 0) self.allocator.free(owned.dns_query);
            return;
        }

        try doh_auto_requests.appendOwnedQuery(&self.requests, req);
        // A failed submit leaves the caller's owned buffer with the caller.
        errdefer _ = self.requests.remove(req.token);

        const had_inner = self.inner != null;
        try self.ensureInnerDriver();
        if (had_inner) {
            self.submitActiveRequest(req.token) catch |err| {
                if (self.inner) |driver| driver.cancel(req.token);
                return err;
            };
        }
    }

    fn submitImpl(ptr: *anyopaque, req: async_driver.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.fixedInnerReady()) {
            const driver = self.inner orelse return error.ProtocolHandlerNotInitialized;
            return driver.submit(req, allocator);
        }

        try doh_auto_requests.appendQuery(self.allocator, &self.requests, req);
        errdefer _ = doh_auto_requests.removeToken(self.allocator, &self.requests, req.token);

        const had_inner = self.inner != null;
        self.ensureInnerDriver() catch |err| {
            logger.warnWithId(SCOPE, req.request_id[0..], "DoH 自动协议激活失败: upstream={s}:{d} error={s}", .{
                self.address,
                self.port,
                @errorName(err),
            });
            return err;
        };
        if (had_inner) {
            self.submitActiveRequest(req.token) catch |err| {
                logger.warnWithId(SCOPE, req.request_id[0..], "DoH 自动协议提交失败: upstream={s}:{d} error={s}", .{
                    self.address,
                    self.port,
                    @errorName(err),
                });
                if (self.inner) |driver| driver.cancel(req.token);
                return err;
            };
        }
    }

    fn cancelImpl(ptr: *anyopaque, token: async_driver.QueryToken) void {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.fixedInnerReady()) {
            if (self.inner) |driver| driver.cancel(token);
            return;
        }

        if (!doh_auto_requests.removeToken(self.allocator, &self.requests, token)) return;
        if (self.inner) |driver| driver.cancel(token);
        if (self.requests.count == 0) {
            self.deactivateInnerDriver();
        }
    }

    fn hasWorkImpl(ptr: *anyopaque) bool {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));
        return if (self.inner) |driver| driver.hasWork() else false;
    }

    fn nextDeadlineNsImpl(ptr: *anyopaque) ?u64 {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));

        if (self.fixedInnerReady()) {
            return if (self.inner) |driver| driver.nextDeadlineNs() else null;
        }

        var nearest = self.requests.nextDeadline();
        if (self.inner) |driver| {
            if (driver.nextDeadlineNs()) |deadline| {
                if (nearest == null or deadline < nearest.?) nearest = deadline;
            }
        }
        return nearest;
    }

    fn pollFdImpl(ptr: *anyopaque) ?async_driver.DriverFd {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));

        return if (self.inner) |driver| driver.pollFd() else null;
    }

    fn onEventImpl(
        ptr: *anyopaque,
        now_ns: u64,
        io_ready: async_driver.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.driveInner(now_ns, allocator, out, .event, io_ready);
    }

    fn onTimeoutImpl(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) anyerror!void {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.driveInner(now_ns, allocator, out, .timeout, .{});
    }

    fn metricsImpl(ptr: *anyopaque) async_driver.DriverMetricsSnapshot {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));

        var snapshot = if (self.inner) |driver| driver.metrics() else async_driver.DriverMetricsSnapshot{};
        snapshot.confirmed_http1 = self.candidate_confirmed and snapshot.multiplexed_connection_ready and self.candidates[self.current_candidate_index].protocol == .doh1;
        snapshot.connection_reuse_total = 0;
        for (self.candidates) |candidate| snapshot.connection_reuse_total += candidate.driver.?.metrics().connection_reuse_total;
        return snapshot;
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *DohAutoAsyncDriver = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn deinit(self: *DohAutoAsyncDriver) void {
        doh_auto_candidates.deinit(self.allocator, self.candidates);
        doh_auto_requests.deinitAll(self.allocator, &self.requests);
        self.allocator.destroy(self);
    }

    const DriveMode = enum {
        event,
        timeout,
    };

    fn driveInner(
        self: *DohAutoAsyncDriver,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver.QueryResponse),
        mode: DriveMode,
        io_ready: async_driver.DriverReady,
    ) anyerror!void {
        if (self.fixedInnerReady()) {
            const driver = self.inner orelse return;
            return switch (mode) {
                .event => driver.onEvent(now_ns, io_ready, allocator, out),
                .timeout => driver.onTimeout(now_ns, allocator, out),
            };
        }
        if (self.requests.count == 0) return;
        if (mode == .timeout and try doh_auto_requests.expireTimedOutToResponses(self.allocator, &self.requests, self.inner, now_ns, allocator, out)) {
            if (self.requests.count == 0) {
                self.deactivateInnerDriver();
                return;
            }
        }
        try self.ensureInnerDriver();

        var candidate_ready = io_ready;
        while (true) {
            const start_len = out.items.len;
            const driver = self.inner orelse return;
            const result = switch (mode) {
                .event => driver.onEvent(now_ns, candidate_ready, allocator, out),
                .timeout => driver.onTimeout(now_ns, allocator, out),
            };
            if (result) {
                self.processCompletedResponses(start_len, out);
                if (try doh_auto_requests.expireTimedOutToResponses(self.allocator, &self.requests, self.inner, now_ns, allocator, out)) {
                    if (self.requests.count == 0) self.deactivateInnerDriver();
                    return;
                }
                return;
            } else |err| {
                // Attempt ALPN/protocol fallback before consuming failed negotiation responses
                // so requests remain tracked and candidate_confirmed stays false.
                if (!self.candidate_confirmed and doh_auto_candidates.isFallbackableError(err)) {
                    if (try self.tryFallback(err, now_ns)) {
                        for (out.items[start_len..]) |*resp| resp.body.deinit();
                        out.items.len = start_len;
                        // Poll readiness belongs to the discarded candidate's fd.
                        candidate_ready = .{};
                        continue;
                    }
                }
                self.processCompletedResponses(start_len, out);
                return err;
            }
        }
    }

    fn processCompletedResponses(
        self: *DohAutoAsyncDriver,
        start_len: usize,
        out: *std.ArrayList(async_driver.QueryResponse),
    ) void {
        if (out.items.len == start_len) return;

        var write_idx = start_len;
        var read_idx = start_len;
        while (read_idx < out.items.len) : (read_idx += 1) {
            var resp = out.items[read_idx];
            resp.body = async_driver.ResponseBody.moveFrom(&out.items[read_idx].body);
            if (doh_auto_requests.removeToken(self.allocator, &self.requests, resp.token)) {
                self.candidate_confirmed = true;
                out.items[write_idx] = resp;
                write_idx += 1;
                continue;
            }
            resp.body.deinit();
        }
        out.items.len = write_idx;
    }

    fn ensureInnerDriver(self: *DohAutoAsyncDriver) !void {
        if (self.inner != null) return;
        try self.switchToCandidate(self.current_candidate_index, 0);
    }

    fn tryFallback(self: *DohAutoAsyncDriver, err: anyerror, now_ns: u64) !bool {
        if (self.candidate_confirmed) return false;
        if (!doh_auto_candidates.isFallbackableError(err)) return false;
        // 自动候选切换只用于协议协商阶段；传输失败直接上报给 upstream policy。

        const next_idx = doh_auto_candidates.nextIndex(self.candidates, self.current_candidate_index, err) orelse return false;
        try self.switchToCandidate(next_idx, now_ns);
        logger.info(SCOPE, "DoH 自动协议回退完成: upstream={s}:{d} protocol={s} from_error={s}", .{
            self.address, self.port, self.candidates[next_idx].protocol.toString(), @errorName(err),
        });
        return true;
    }

    fn switchToCandidate(self: *DohAutoAsyncDriver, candidate_idx: usize, now_ns: u64) !void {
        self.deactivateInnerDriver();
        self.current_candidate_index = candidate_idx;
        self.candidate_confirmed = false;
        self.inner = self.candidates[candidate_idx].driver.?;
        errdefer self.deactivateInnerDriver();
        logger.debug(SCOPE, "DoH 自动协议候选已启用: upstream={s}:{d} protocol={s} index={d}/{d}", .{
            self.address,
            self.port,
            self.candidates[candidate_idx].protocol.toString(),
            candidate_idx + 1,
            self.candidates.len,
        });

        const driver = self.inner orelse return error.ProtocolHandlerNotInitialized;
        try doh_auto_requests.submitActiveToDriver(self.allocator, &self.requests, driver, now_ns);
    }

    fn submitActiveRequest(self: *DohAutoAsyncDriver, token: async_driver.QueryToken) !void {
        const driver = self.inner orelse return error.ProtocolHandlerNotInitialized;
        try doh_auto_requests.submitToken(self.allocator, &self.requests, driver, token);
    }

    fn deactivateInnerDriver(self: *DohAutoAsyncDriver) void {
        if (self.inner) |driver| driver.reset() catch unreachable;
        self.inner = null;
        self.candidate_confirmed = false;
    }

    fn fixedInnerReady(self: *const DohAutoAsyncDriver) bool {
        return self.candidate_confirmed and self.requests.count == 0;
    }
};

fn createCandidateDriver(io: std.Io, allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !async_driver.AsyncDriver {
    return switch (config.protocol) {
        .doh1 => (try Doh1AsyncDriver.init(io, allocator, config)).asDriver(),
        .doh2 => (try Doh2AsyncDriver.init(io, allocator, config)).asDriver(),
        .doh3 => (try Doh3AsyncDriver.init(io, allocator, config)).asDriver(),
        else => error.UnsupportedProtocol,
    };
}
