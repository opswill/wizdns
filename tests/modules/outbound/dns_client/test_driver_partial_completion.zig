// Client drive failures preserve completed responses before propagating to the resolver.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const async_driver = clients.async_driver;

test "DoH drivers: ready success survives a subsequent client drive failure" {
    const allocator = std.testing.allocator;
    inline for (.{ clients.doh1_driver.Doh1AsyncDriver, clients.doh2_driver.DohAsyncDriver }) |Driver| {
        const h1 = Driver == clients.doh1_driver.Doh1AsyncDriver;
        for ([_]bool{ false, true }) |timeout| {
            const driver = try Driver.init(std.testing.io, allocator, .{
                .protocol = if (h1) .doh1 else .doh2,
                .request_capacity = 8,
                .address = "127.0.0.1",
                .port = 443,
                .tls_config = .{ .server_name = "localhost" },
            });
            defer driver.asDriver().deinit();
            const now = wizdns.platform.compat.time.monotonicNs();
            try driver.asDriver().submit(.{ .token = 1, .request_id = @splat(0), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = now + std.time.ns_per_s }, allocator);
            const handle = if (h1) driver.client.pending_requests.head.? else driver.client.pending_streams.head.?;
            if (h1) {
                while (driver.client.pending_requests.pop() != null) {}
                driver.client.ready_requests.push(handle);
                handle.status_code = 200;
                handle.body_mode = .content_length;
                handle.body_len = 4;
            } else {
                driver.client.schedule.remove(handle);
                while (driver.client.pending_streams.pop() != null) {}
                driver.client.ready_streams.push(handle);
                handle.http_status = 200;
            }
            try handle.response_data.appendSlice(allocator, &.{ 0, 0, 0x81, 0x80 });
            handle.response_complete = true;
            handle.reaped = true;
            // Missing TLS/H2 session forces a client error after completion has become final.
            driver.client.connected = true;
            driver.client.phase = .active;
            driver.client.last_used_ns = now;
            var out: std.ArrayList(async_driver.QueryResponse) = .empty;
            defer {
                for (out.items) |*response| response.body.deinit();
                out.deinit(allocator);
            }
            const result = if (timeout) driver.asDriver().onTimeout(now, allocator, &out) else driver.asDriver().onEvent(now, .{ .readable = true, .writable = false }, allocator, &out);
            try std.testing.expectError(error.ProtocolHandlerNotInitialized, result);
            try std.testing.expectEqual(@as(usize, 1), out.items.len);
            try std.testing.expectEqual(@as(u64, 1), out.items[0].token);
            try std.testing.expect(out.items[0].err == null);
            try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x81, 0x80 }, out.items[0].body.slice());
            try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
            try std.testing.expectEqual(@as(usize, 0), driver.client.readyCount());
        }
    }
}

const QuicFixture = struct {
    requests: struct { count: usize = 1 } = .{},
    client: Client = .{},
    const Client = struct {
        ready: bool = false,
        discarded: bool = false,
        readable: bool = false,
        writable: bool = false,
        pub fn readyCount(self: *@This()) usize {
            return @intFromBool(self.ready);
        }
        pub fn closeIdleConnectionIfQuiescent(_: *@This(), _: u64) bool {
            return false;
        }
        pub fn drive(self: *@This(), _: u64, readable: bool, writable: bool) !void {
            self.readable = readable;
            self.writable = writable;
            self.ready = true;
            return error.InjectedDriveFailure;
        }
        pub fn discardCachedTlsSessionAfterFailure(self: *@This(), _: anyerror) void {
            self.discarded = true;
        }
    };
    pub fn drainReady(self: *@This(), _: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        if (!self.client.ready) return;
        try out.append(allocator, .{ .token = 7 });
        self.client.ready = false;
        return;
    }
};

test "shared QUIC driver: primary terminal auxiliary and timeout preserve partial results without inventing data readiness" {
    const core = clients.quic_async_driver_core;
    for ([_]enum { primary, terminal, auxiliary, timeout }{ .primary, .terminal, .auxiliary, .timeout }) |mode| {
        var fixture: QuicFixture = .{};
        var out: std.ArrayList(async_driver.QueryResponse) = .empty;
        defer out.deinit(std.testing.allocator);
        const result = if (mode == .timeout) core.onTimeout(&fixture, 0, std.testing.allocator, &out) else core.onEvent(&fixture, 0, .{ .readable = mode == .primary, .terminal = mode == .terminal, .auxiliary = mode == .auxiliary }, std.testing.allocator, &out);
        try std.testing.expectEqual(mode == .primary or mode == .terminal, fixture.client.readable);
        try std.testing.expect(!fixture.client.writable);
        try std.testing.expectError(error.InjectedDriveFailure, result);
        try std.testing.expectEqual(@as(usize, 1), out.items.len);
        try std.testing.expectEqual(@as(u64, 7), out.items[0].token);
        try std.testing.expect(fixture.client.discarded);
        try std.testing.expect(!fixture.client.ready);
    }
}
