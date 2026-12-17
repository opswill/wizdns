// Drives one test query with the production readiness, deadline and completion contracts.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const driver_api = wizdns.internals.outbound.dns_client.async_driver;
const driver_poll = wizdns.internals.upstream.resolver.runtime_poll;

/// Caller owns the driver and returned packet; unmatched completion bodies are released here.
pub fn query(
    driver: driver_api.AsyncDriver,
    packet: []const u8,
    allocator: std.mem.Allocator,
    timeout_ms: u32,
    token: driver_api.QueryToken,
    request_id: [8]u8,
) ![]const u8 {
    const deadline = compat.time.monotonicNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
    try driver.submit(.{ .token = token, .request_id = request_id, .dns_query = packet, .deadline_ns = deadline }, allocator);
    errdefer driver.cancel(token);
    var out: std.ArrayList(driver_api.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    var ready: driver_api.DriverReady = .{};
    while (true) {
        const now = compat.time.monotonicNs();
        if (now >= deadline and !ready.hasAny()) return error.Timeout;
        const driver_deadline = if (ready.hasAny()) null else driver.nextDeadlineNs();
        const result = if (driver_deadline != null and now >= driver_deadline.?)
            driver.onTimeout(now, allocator, &out)
        else
            driver.onEvent(now, ready, allocator, &out);
        ready = .{};
        // A final completion remains authoritative even when a later operation failed.
        while (out.items.len != 0) {
            var response = out.orderedRemove(0);
            defer response.body.deinit();
            if (response.token != token) continue;
            if (response.err) |err| return err;
            if (response.drop) return error.NoResponse;
            return allocator.dupe(u8, response.body.slice());
        }
        try result;
        ready = try waitReady(driver, deadline, null);
    }
}

/// An observer wakes the caller without being delivered as driver socket readiness.
pub fn waitReady(driver: driver_api.AsyncDriver, deadline: u64, observer: ?compat.socket.socket_t) !driver_api.DriverReady {
    while (true) {
        const now = compat.time.monotonicNs();
        if (now >= deadline) return error.Timeout;
        const wake_at = if (driver.nextDeadlineNs()) |next| @min(deadline, next) else deadline;
        const immediate = driver.hasWork();
        if (!immediate and wake_at <= now) return .{};
        const fd = driver.pollFd();
        if (fd != null or observer != null) {
            var pfds = [_]compat.poll.pollfd{
                .{ .fd = if (fd) |value| value.fd else compat.poll.INVALID_FD, .events = if (fd) |value| driver_poll.pollEventsFromDriverFd(value) else 0, .revents = 0 },
                .{ .fd = if (fd) |value| value.read_watch_fd orelse compat.poll.INVALID_FD else compat.poll.INVALID_FD, .events = @intCast(compat.poll.POLL.IN), .revents = 0 },
                .{ .fd = observer orelse compat.poll.INVALID_FD, .events = @intCast(compat.poll.POLL.IN), .revents = 0 },
            };
            const count: usize = if (observer != null) 3 else if (fd.?.read_watch_fd != null) 2 else 1;
            const wait_ms = if (immediate) 0 else compat.time.pollTimeoutMs(wake_at - now);
            const ready_count = compat.poll.poll(pfds[0..count], wait_ms) catch |err| {
                if (err == error.Interrupted) continue;
                return err;
            };
            if (ready_count == 0 and !immediate and compat.time.monotonicNs() < wake_at) continue;
            return if (fd) |value| driver_poll.driverReadyBatch(value, pfds[0..2]) orelse .{} else .{};
        }
        if (immediate) return .{};
        try std.Io.sleep(std.testing.io, .fromNanoseconds(wake_at - now), .awake);
    }
}
