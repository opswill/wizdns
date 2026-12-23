// Shared async-driver control flow for QUIC based DNS clients.

const std = @import("std");
const async_driver = @import("../async_driver.zig");
const request_tracker = @import("../async_request_tracker.zig");

pub fn drainReady(self: anytype, now_ns: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) anyerror!void {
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
}

pub fn nextDeadlineNs(self: anytype) ?u64 {
    var close_deadline: ?u64 = null;
    if (self.requests.count == 0 and self.client.readyCount() == 0) {
        close_deadline = self.client.quiescentCloseDeadlineNs();
    }
    var nearest = self.client.nextDeadlineNs();
    if (close_deadline) |deadline| {
        if (nearest == null or deadline < nearest.?) nearest = deadline;
    }
    return nearest;
}

fn checkIdleAndCloseIfQuiescent(self: anytype, now_ns: u64) bool {
    if (self.requests.count != 0 or self.client.readyCount() != 0) return false;
    return self.client.closeIdleConnectionIfQuiescent(now_ns);
}

pub fn onEvent(
    self: anytype,
    now_ns: u64,
    io_ready: async_driver.DriverReady,
    allocator: std.mem.Allocator,
    out: *std.ArrayList(async_driver.QueryResponse),
) anyerror!void {
    if (checkIdleAndCloseIfQuiescent(self, now_ns)) return;
    self.client.drive(now_ns, io_ready.readable or io_ready.terminal, io_ready.writable) catch |err| {
        self.client.discardCachedTlsSessionAfterFailure(err);
        try self.drainReady(now_ns, allocator, out);
        return err;
    };
    return self.drainReady(now_ns, allocator, out);
}

pub fn onTimeout(
    self: anytype,
    now_ns: u64,
    allocator: std.mem.Allocator,
    out: *std.ArrayList(async_driver.QueryResponse),
) anyerror!void {
    if (checkIdleAndCloseIfQuiescent(self, now_ns)) return;
    try self.drainReady(now_ns, allocator, out);
    self.client.drive(now_ns, false, false) catch |err| {
        self.client.discardCachedTlsSessionAfterFailure(err);
        try self.drainReady(now_ns, allocator, out);
        return err;
    };
    try self.drainReady(now_ns, allocator, out);
    return;
}

pub fn deinit(self: anytype) void {
    request_tracker.cancelAll(self);
    self.client.deinit();
    self.requests.deinit();
    self.allocator.destroy(self);
}
