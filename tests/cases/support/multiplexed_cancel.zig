// Real multiplexed cancellation, late response isolation, token reuse and process shutdown matrix.
const std = @import("std");
const async_query = @import("../../support/dns/async_query.zig");
const runtime = @import("dns_client_runtime.zig");

const Driver = runtime.client_mod.async_driver.AsyncDriver;
const Response = runtime.client_mod.async_driver.QueryResponse;
const Datagram = struct {
    bytes: [512]u8 = undefined,
    len: usize = 0,
    peer: runtime.dns_resolve.Address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0),
};

fn drive(driver: Driver, out: *std.ArrayList(Response), deadline: u64, observer: ?runtime.socket.socket_t) !void {
    var now = runtime.time.monotonicNs();
    if (driver.nextDeadlineNs()) |timer| {
        if (now >= timer) return driver.onTimeout(now, std.testing.allocator, out);
    }
    try driver.onEvent(now, .{}, std.testing.allocator, out);
    if (out.items.len != 0) return;
    const ready = try async_query.waitReady(driver, deadline, observer);
    now = runtime.time.monotonicNs();
    if (!ready.hasAny()) {
        if (driver.nextDeadlineNs()) |timer| {
            if (now >= timer) return driver.onTimeout(now, std.testing.allocator, out);
        }
    }
    try driver.onEvent(now, ready, std.testing.allocator, out);
}

// After server exit UDP can report ICMP failure and TLS can report EOF/reset.
// Retain canceled responses and reject unrelated errors.
fn driveAfterShutdown(driver: Driver, out: *std.ArrayList(Response)) !void {
    driver.onEvent(runtime.time.monotonicNs(), .{}, std.testing.allocator, out) catch |err| switch (err) {
        error.IoFailed,
        error.ConnectionClosed,
        error.ConnectionReset,
        error.BrokenPipe,
        error.SSLReadFailed,
        error.SSLWriteFailed,
        => {},
        else => return err,
    };
}

fn receiveQuery(driver: Driver, blackhole: runtime.socket.socket_t, out: *std.ArrayList(Response)) !Datagram {
    const deadline = runtime.time.monotonicNs() + 3 * std.time.ns_per_s;
    var result: Datagram = .{};
    while (true) {
        result.len = runtime.net.recvfrom(blackhole, &result.bytes, 0, result.peer.sockaddrMut(), &result.peer.len) catch |err| switch (err) {
            error.WouldBlock => {
                if (runtime.time.monotonicNs() >= deadline) return error.UpstreamSubmissionTimeout;
                try drive(driver, out, deadline, blackhole);
                try std.testing.expectEqual(@as(usize, 0), out.items.len);
                continue;
            },
            else => return err,
        };
        return result;
    }
}

fn replyDatagram(fd: runtime.socket.socket_t, request: *const Datagram) !void {
    const body = try runtime.dns.buildRejectResponse(request.bytes[0..request.len], 3, std.testing.allocator);
    defer std.testing.allocator.free(body);
    try std.testing.expectEqual(body.len, try runtime.net.sendto(fd, body, 0, request.peer.sockaddrConst(), request.peer.getOsSockLen()));
}

pub fn verify(port: u16, blackhole: runtime.socket.socket_t, protocol: @FieldType(runtime.client_mod.protocol.ProtocolConfig, "protocol"), child: *std.process.Child) !void {
    const allocator = std.testing.allocator;
    var driver = try runtime.client_factory.createAsyncDriver(std.testing.io, allocator, .{
        .protocol = protocol,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = port,
        .tls_config = .{ .insecure_skip_verify = true, .min_version = if (protocol == .doh2) .tls_1_2 else .tls_1_3, .alpn_protocols = switch (protocol) {
            .doh2 => &.{"h2"},
            .doh3 => &.{"h3"},
            .doq => null,
            else => unreachable,
        } },
        .timeout_ms = 5000,
    });
    defer driver.deinit();
    var out: std.ArrayList(Response) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    const canceled = try runtime.buildDnsQuery(allocator, 0x7101, "cancel.owner.test", 1);
    defer allocator.free(canceled);
    const survivor = try runtime.buildDnsQuery(allocator, 0x7102, "survivor.owner.test", 1);
    defer allocator.free(survivor);
    try driver.submit(.{ .token = 1, .request_id = "CANCEL01".*, .dns_query = canceled, .deadline_ns = runtime.net.makeDeadlineNs(5000).? }, allocator);
    const old_request = try receiveQuery(driver, blackhole, &out);
    const connection = driver.pollFd().?.fd;
    try driver.submit(.{ .token = 2, .request_id = "SURVIVE1".*, .dns_query = survivor, .deadline_ns = runtime.net.makeDeadlineNs(5000).? }, allocator);
    const live_request = try receiveQuery(driver, blackhole, &out);
    try std.testing.expectEqualSlices(u8, canceled[2..], old_request.bytes[2..old_request.len]);
    try std.testing.expectEqualSlices(u8, survivor[2..], live_request.bytes[2..live_request.len]);
    driver.cancel(1);
    driver.cancel(1);
    var canceled_done = false;
    const cancel_deadline = runtime.net.makeDeadlineNs(5000).?;
    while (!canceled_done) {
        if (runtime.time.monotonicNs() >= cancel_deadline) return error.CancellationTimeout;
        try drive(driver, &out, cancel_deadline, null);
        for (out.items) |*response| {
            try std.testing.expectEqual(@as(u64, 1), response.token);
            try std.testing.expect(response.err != null);
            try std.testing.expect(!canceled_done);
            canceled_done = true;
            response.body.deinit();
        }
        out.clearRetainingCapacity();
    }
    // Deliver the canceled query's response late while a different stream is still pending.
    try replyDatagram(blackhole, &old_request);
    try replyDatagram(blackhole, &live_request);
    const response_deadline = runtime.net.makeDeadlineNs(5000).?;
    var survivor_done = false;
    while (!survivor_done) {
        if (runtime.time.monotonicNs() >= response_deadline) return error.SurvivorTimeout;
        try drive(driver, &out, response_deadline, null);
        for (out.items) |*response| {
            try std.testing.expectEqual(@as(u64, 2), response.token);
            try std.testing.expect(response.err == null);
            try runtime.dns.response_validation.validateResponseMatchesQuery(response.body.slice(), survivor);
            const header = try runtime.dns.parseHeader(response.body.slice());
            try std.testing.expectEqual(@as(u16, 0x7102), header.id);
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
            try std.testing.expect(!survivor_done);
            survivor_done = true;
            response.body.deinit();
        }
        out.clearRetainingCapacity();
    }
    const health = try runtime.buildDnsQuery(allocator, 0x7103, "health.owner.test", 1);
    defer allocator.free(health);
    const result = try async_query.query(driver, health, allocator, 2000, 1, "REUSE001".*);
    defer allocator.free(result);
    try runtime.dns.response_validation.validateResponseMatchesQuery(result, health);
    try std.testing.expectEqual(@as(u4, 3), (try runtime.dns.parseHeader(result)).rcode);
    try std.testing.expectEqual(connection, driver.pollFd().?.fd);
    try std.testing.expect(driver.metrics().connection_reuse_total >= 2);
    // Leave several admitted streams alive on the reused session during process shutdown.
    for (0..4) |index| {
        const query = try runtime.buildDnsQuery(allocator, @intCast(0x7200 + index), "shutdown.owner.test", 1);
        defer allocator.free(query);
        try driver.submit(.{ .token = 10 + index, .request_id = "STOPTEST".*, .dns_query = query, .deadline_ns = runtime.net.makeDeadlineNs(30000).? }, allocator);
        const request = try receiveQuery(driver, blackhole, &out);
        try std.testing.expectEqualSlices(u8, query[2..], request.bytes[2..request.len]);
    }
    try std.testing.expectEqual(connection, driver.pollFd().?.fd);
    try @import("../../support/core/process_runner.zig").stopGracefully(child);
    // UDP close is not an EOF notification: drain client operations explicitly after server exit.
    for (0..4) |index| driver.cancel(10 + index);
    var seen: [4]bool = @splat(false);
    var count: usize = 0;
    const drain_deadline = runtime.net.makeDeadlineNs(5000).?;
    while (count < seen.len) {
        if (runtime.time.monotonicNs() >= drain_deadline) return error.ShutdownDrainTimeout;
        try driveAfterShutdown(driver, &out);
        for (out.items) |*response| {
            try std.testing.expect(response.token >= 10 and response.token < 14);
            const index = response.token - 10;
            try std.testing.expect(!seen[index]);
            try std.testing.expect(response.err != null);
            seen[index] = true;
            count += 1;
            response.body.deinit();
        }
        out.clearRetainingCapacity();
    }
    try driveAfterShutdown(driver, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}
