// Shared query driving preserves final completions, timer delivery, continuation and cancellation.
const std = @import("std");
const wizdns = @import("wizdns");
const api = wizdns.internals.outbound.dns_client.async_driver;
const compat = wizdns.platform.compat;
const query = @import("../../support/dns/async_query.zig").query;
const waitReady = @import("../../support/dns/async_query.zig").waitReady;

const Driver = struct {
    mode: enum { completion_error, callback_error, response_error, drop, timer, work, idle },
    fd: ?compat.socket.socket_t = null,
    auxiliary: ?compat.socket.socket_t = null,
    token: u64 = 0,
    request_id: [8]u8 = @splat(0),
    deadline: ?u64 = null,
    events: usize = 0,
    timers: usize = 0,
    cancellations: usize = 0,

    fn asDriver(self: *Driver) api.AsyncDriver {
        return .{ .ptr = self, .vtable = &.{
            .submit = submit,
            .cancel = cancel,
            .next_deadline_ns = nextDeadline,
            .poll_fd = pollFd,
            .has_work = hasWork,
            .on_event = onEvent,
            .on_timeout = onTimeout,
            .metrics = metrics,
            .deinit = deinit,
        } };
    }
    fn submit(ptr: *anyopaque, request: api.QueryRequest, _: std.mem.Allocator) !void {
        const self: *Driver = @ptrCast(@alignCast(ptr));
        self.token = request.token;
        self.request_id = request.request_id;
        self.deadline = if (self.mode == .timer) compat.time.monotonicNs() + std.time.ns_per_ms else null;
    }
    fn cancel(ptr: *anyopaque, token: api.QueryToken) void {
        const self: *Driver = @ptrCast(@alignCast(ptr));
        std.debug.assert(token == self.token);
        self.cancellations += 1;
    }
    fn nextDeadline(ptr: *anyopaque) ?u64 {
        const self: *Driver = @ptrCast(@alignCast(ptr));
        return self.deadline;
    }
    fn pollFd(ptr: *anyopaque) ?api.DriverFd {
        const self: *Driver = @ptrCast(@alignCast(ptr));
        return if (self.fd) |fd| .{ .fd = fd, .interest = .{ .read = true }, .read_watch_fd = self.auxiliary } else null;
    }
    fn hasWork(ptr: *anyopaque) bool {
        const self: *Driver = @ptrCast(@alignCast(ptr));
        return self.mode == .work and self.events < 2;
    }
    fn emit(token: u64, allocator: std.mem.Allocator, out: *std.ArrayList(api.QueryResponse)) !void {
        const response = try out.addOne(allocator);
        response.* = .{ .token = token };
        response.body = .allocatorOwned(allocator, try allocator.dupe(u8, "ok"));
    }
    fn onEvent(ptr: *anyopaque, _: u64, _: api.DriverReady, allocator: std.mem.Allocator, out: *std.ArrayList(api.QueryResponse)) !void {
        const self: *Driver = @ptrCast(@alignCast(ptr));
        self.events += 1;
        switch (self.mode) {
            .timer, .idle => {},
            .callback_error => return error.CallbackFailed,
            .completion_error => {
                try emit(self.token + 1, allocator, out);
                try emit(self.token, allocator, out);
                try emit(self.token + 2, allocator, out);
                return error.CallbackFailed;
            },
            .response_error, .drop => {
                try out.append(allocator, .{ .token = self.token, .err = if (self.mode == .response_error) error.QueryFailed else null, .drop = self.mode == .drop });
                return error.CallbackFailed;
            },
            .work => if (self.events == 2) try emit(self.token, allocator, out),
        }
    }
    fn onTimeout(ptr: *anyopaque, now: u64, allocator: std.mem.Allocator, out: *std.ArrayList(api.QueryResponse)) !void {
        const self: *Driver = @ptrCast(@alignCast(ptr));
        self.timers += 1;
        if (self.deadline == null or now < self.deadline.?) return error.TimerDeliveredEarly;
        self.deadline = null;
        try emit(self.token, allocator, out);
    }
    fn metrics(_: *anyopaque) api.DriverMetricsSnapshot {
        return .{};
    }
    fn deinit(_: *anyopaque) void {}
};

test "async query: final completion precedes a callback error and all response bodies are released" {
    var driver: Driver = .{ .mode = .completion_error };
    const response = try query(driver.asDriver(), "request", std.testing.allocator, 5000, 17, "COMPLETE".*);
    defer std.testing.allocator.free(response);
    try std.testing.expectEqualStrings("ok", response);
    try std.testing.expectEqual(@as(usize, 0), driver.cancellations);
    try std.testing.expectEqual(@as(u64, 17), driver.token);
    try std.testing.expectEqualStrings("COMPLETE", &driver.request_id);
}

test "async query: response errors drops callback failures and deadline expiry cancel once" {
    const Case = struct { mode: @FieldType(Driver, "mode"), expected: anyerror };
    for ([_]Case{
        .{ .mode = .response_error, .expected = error.QueryFailed },
        .{ .mode = .drop, .expected = error.NoResponse },
        .{ .mode = .callback_error, .expected = error.CallbackFailed },
        .{ .mode = .idle, .expected = error.Timeout },
    }) |case| {
        var driver: Driver = .{ .mode = case.mode };
        try std.testing.expectError(case.expected, query(driver.asDriver(), "request", std.testing.allocator, if (case.mode == .idle) 5 else 5000, 18, "ERRORS00".*));
        try std.testing.expectEqual(@as(usize, 1), driver.cancellations);
        try std.testing.expectEqual(@as(usize, 1), driver.events);
    }
}

test "async query: driver timer is delivered with or without an idle socket" {
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    for ([_]?compat.socket.socket_t{ null, endpoint.recv_sock }) |fd| {
        var driver: Driver = .{ .mode = .timer, .fd = fd };
        const response = try query(driver.asDriver(), "request", std.testing.allocator, 5000, 19, "TIMER000".*);
        defer std.testing.allocator.free(response);
        try std.testing.expectEqualStrings("ok", response);
        try std.testing.expectEqual(@as(usize, 1), driver.timers);
        try std.testing.expectEqual(@as(usize, 1), driver.events);
    }
}

test "async query: pending work requests another owner turn without a socket or timer" {
    var driver: Driver = .{ .mode = .work };
    const response = try query(driver.asDriver(), "request", std.testing.allocator, 5000, 20, "WORK0000".*);
    defer std.testing.allocator.free(response);
    try std.testing.expectEqualStrings("ok", response);
    try std.testing.expectEqual(@as(usize, 2), driver.events);
    try std.testing.expectEqual(@as(usize, 0), driver.timers);
}

test "async query: observer readiness wakes a caller without becoming driver readiness" {
    var primary = try compat.wakeup.WakeupSocket.init();
    defer primary.deinit();
    var observer = try compat.wakeup.WakeupSocket.init();
    defer observer.deinit();
    observer.trigger();
    for ([_]?compat.socket.socket_t{ null, primary.recv_sock }) |fd| {
        var driver: Driver = .{ .mode = .idle, .fd = fd };
        const ready = try waitReady(driver.asDriver(), compat.net.makeDeadlineNs(5000).?, observer.recv_sock);
        try std.testing.expect(!ready.hasAny());
        try std.testing.expectEqual(@as(usize, 0), driver.events);
    }
    var driver: Driver = .{ .mode = .idle, .fd = primary.recv_sock, .auxiliary = observer.recv_sock };
    const ready = try waitReady(driver.asDriver(), compat.net.makeDeadlineNs(5000).?, null);
    try std.testing.expect(ready.auxiliary);
    try std.testing.expect(!ready.readable and !ready.writable);
}
