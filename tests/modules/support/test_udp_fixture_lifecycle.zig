// UDP fixtures publish bound ports synchronously and release them on stop or failed initialization.
const std = @import("std");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "support: UDP fixtures own distinct ports before the first query" {
    var servers: [4]fixtures.CountingUdpServer = @splat(.{});
    var started: usize = 0;
    defer for (servers[0..started]) |*server| server.deinit();
    for (&servers, 0..) |*server, i| {
        try server.init(0, .{ .reject = .{ .rcode = @intCast(i + 2) } });
        started += 1;
        try std.testing.expect(server.port != 0);
        for (servers[0..i]) |other| try std.testing.expect(server.port != other.port);
        var duplicate: fixtures.CountingUdpServer = .{};
        if (duplicate.init(server.port, .no_response)) |_| {
            duplicate.deinit();
            return error.ExpectedOccupiedPortFailure;
        } else |err| {
            if (!fixtures.socket.isBindConflict(err)) return err;
        }
        try std.testing.expect(duplicate.thread == null);
        duplicate.deinit();
        const fd = try fixtures.socket.socket(fixtures.socket.AF.INET, fixtures.socket.SOCK.DGRAM, fixtures.socket.IPPROTO.UDP);
        defer fixtures.socket.close(fd);
        try fixtures.socket.setRecvTimeoutMs(fd, 1000);
        const query = try fixtures.buildDnsQuery(std.testing.allocator, @intCast(i), "fixture.test", 1);
        defer std.testing.allocator.free(query);
        const target = fixtures.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, server.port);
        try std.testing.expectEqual(query.len, try fixtures.net.sendto(fd, query, 0, target.sockaddrConst(), target.getOsSockLen()));
        var response: [512]u8 = undefined;
        const n = try fixtures.net.recv(fd, &response, 0);
        const header = try fixtures.dns.parseHeader(response[0..n]);
        try std.testing.expectEqual(@as(u16, @intCast(i)), header.id);
        try std.testing.expectEqual(@as(u4, @intCast(i + 2)), header.rcode);
        try std.testing.expectEqual(@as(u32, 1), server.queryCount());
    }
}

test "support: stopped UDP fixture releases its bound port and can restart" {
    var server: fixtures.CountingUdpServer = .{};
    try server.init(0, .no_response);
    const port = server.port;
    server.deinit();
    server.deinit();
    try server.init(port, .no_response);
    defer server.deinit();
    try std.testing.expectEqual(port, server.port);
    try std.testing.expectEqual(@as(u32, 0), server.queryCount());
}

test "support: UDP fixtures reject another initialization while their owner thread is live" {
    const Mock = @import("../../cases/support/case_upstream.zig").UdpMockUpstreamServer;
    inline for (.{ fixtures.CountingUdpServer, Mock }) |Server| {
        var server: Server = .{};
        if (Server == Mock) {
            try server.init(0, .{ .reject = 3 });
        } else try server.init(0, .no_response);
        defer server.deinit();
        const port = server.port;
        if (Server == Mock) {
            try std.testing.expectError(error.AlreadyRunning, server.init(0, .{ .reject = 5 }));
        } else try std.testing.expectError(error.AlreadyRunning, server.init(0, .no_response));
        try std.testing.expectEqual(port, server.port);
    }
}

test "support: UDP query count publishes the captured packet before reporting receipt" {
    var server: fixtures.CountingUdpServer = .{};
    try server.init(0, .no_response);
    defer server.deinit();
    const fd = try fixtures.socket.socket(fixtures.socket.AF.INET, fixtures.socket.SOCK.DGRAM, fixtures.socket.IPPROTO.UDP);
    defer fixtures.socket.close(fd);
    const target = fixtures.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, server.port);
    for (0..64) |index| {
        const query = try fixtures.buildDnsQuery(std.testing.allocator, @intCast(index), "publication.fixture.test", 1);
        defer std.testing.allocator.free(query);
        try std.testing.expectEqual(query.len, try fixtures.net.sendto(fd, query, 0, target.sockaddrConst(), target.getOsSockLen()));
        const deadline = fixtures.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (server.queryCount() < index + 1) {
            if (fixtures.time.monotonicNs() >= deadline) return error.QueryReceiptTimeout;
            std.atomic.spinLoopHint();
        }
        const captured = try server.copyLastQuery(std.testing.allocator);
        defer std.testing.allocator.free(captured);
        try std.testing.expectEqualSlices(u8, query, captured);
    }
}

test "support: UDP query waits for a delayed response without resending" {
    var server = fixtures.CountingUdpServer{};
    try server.init(0, .{ .reject = .{ .rcode = 3, .delay_ms = 350 } });
    defer server.deinit();
    const response = try fixtures.queryDnsOverUdp(server.port, "delayed.fixture.test", 1, 0xD502, 2000, std.testing.allocator);
    defer std.testing.allocator.free(response);
    const header = try fixtures.dns.parseHeader(response);
    try std.testing.expectEqual(@as(u16, 0xD502), header.id);
    try std.testing.expectEqual(@as(u4, 3), header.rcode);
    server.deinit();
    try std.testing.expectEqual(@as(u32, 1), server.queryCount());
}

test "support: UDP query timeout sends exactly one request" {
    var server = fixtures.CountingUdpServer{};
    try server.init(0, .no_response);
    defer server.deinit();
    try std.testing.expectError(error.Timeout, fixtures.queryDnsOverUdp(server.port, "timeout.fixture.test", 1, 0xD503, 350, std.testing.allocator));
    server.deinit();
    try std.testing.expectEqual(@as(u32, 1), server.queryCount());
}

test "support: UDP fixtures receive full padded queries and remain usable afterward" {
    const allocator = std.testing.allocator;
    const query = try fixtures.buildDnsQuery(allocator, 0xD504, "padded.fixture.test", 1);
    defer allocator.free(query);
    var builder = fixtures.dns.edns.EdnsOptBuilder.init(allocator);
    defer builder.deinit();
    const padding = try allocator.alloc(u8, 8192);
    @memset(padding, 0);
    try builder.addOption(.PADDING, padding);
    const opt = try builder.build();
    defer opt.deinitOwned(allocator);
    const padded = try fixtures.dns.modifyEdns(query, &opt, allocator);
    defer allocator.free(padded);

    var counting = fixtures.CountingUdpServer{};
    try counting.init(0, .{ .reject = .{ .rcode = 3 } });
    defer counting.deinit();
    var mock = @import("../../cases/support/case_upstream.zig").UdpMockUpstreamServer{};
    try mock.init(0, .{ .reject = 3 });
    defer mock.deinit();
    for ([_]u16{ counting.port, mock.port }, 0..) |port, index| {
        const response = try fixtures.queryDnsOverUdpRaw(port, padded, 2000, allocator);
        defer allocator.free(response);
        const header = try fixtures.dns.parseHeader(response);
        try std.testing.expectEqual(@as(u16, 0xD504), header.id);
        try std.testing.expectEqual(@as(u4, 3), header.rcode);
        if (index == 0) {
            const captured = try counting.copyLastQuery(allocator);
            defer allocator.free(captured);
            try std.testing.expectEqualSlices(u8, padded, captured);
        }

        const followup = try fixtures.queryDnsOverUdp(port, "after.padding.test", 1, 0xD505, 2000, allocator);
        defer allocator.free(followup);
        const followup_header = try fixtures.dns.parseHeader(followup);
        try std.testing.expectEqual(@as(u16, 0xD505), followup_header.id);
        try std.testing.expectEqual(@as(u4, 3), followup_header.rcode);
    }
    try std.testing.expectEqual(@as(u32, 2), counting.queryCount());
}

test "support: UDP fixtures reject address-reuse binds for their owned endpoint" {
    const Mock = @import("../../cases/support/case_upstream.zig").UdpMockUpstreamServer;
    const port_reservation = @import("../../support/core/port_reservation.zig");
    inline for (.{ fixtures.CountingUdpServer, Mock }) |Server| {
        var server: Server = .{};
        if (Server == Mock) {
            try server.init(0, .{ .reject = 3 });
        } else try server.init(0, .no_response);
        defer server.deinit();
        try std.testing.expect(!try port_reservation.allowsReuseBind(server.port, false));
    }
}
