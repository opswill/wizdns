// Resource response fixtures stop without fabricated requests or waiting for peer closure.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const stream_io = @import("wizdns").internals.transport.socks5_address;
const Server = @import("http_response_server.zig").ResponseServer;
const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

fn connect(port: u16) !compat.socket.socket_t {
    const client = try compat.socket.socketNonBlockingCloseOnExec(compat.socket.AF.INET, compat.socket.SOCK.STREAM, compat.socket.IPPROTO.TCP);
    errdefer compat.socket.close(client);
    const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    compat.socket.connect(client, address.sockaddrConst(), address.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        else => return err,
    };
    try compat.net.waitConnect(client, compat.net.makeDeadlineNs(1000));
    return client;
}

test "resource HTTP fixture: shutdown does not consume unused scripted attempts" {
    var attempts = std.atomic.Value(usize).init(0);
    var server = try Server.init(std.testing.allocator, &.{ response, response }, &.{ 0, 0 }, &attempts);
    try server.deinit();
    try std.testing.expectEqual(@as(usize, 0), attempts.load(.monotonic));
}

test "resource HTTP fixture: shutdown interrupts incomplete requests and delayed closes" {
    for ([_]bool{ false, true }) |complete_request| {
        var attempts = std.atomic.Value(usize).init(0);
        var server = try Server.init(std.testing.allocator, &.{response}, &.{60000}, &attempts);
        var stopped = false;
        defer if (!stopped) server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
        const client = try connect(server.port);
        defer compat.socket.close(client);
        const deadline = compat.net.makeDeadlineNs(1000);
        const request = if (complete_request) "GET / HTTP/1.1\r\nHost: local\r\n\r\n" else "GET / HTTP/1.1\r\n";
        try stream_io.sendAll(client, request, deadline);
        while (attempts.load(.monotonic) == 0) {
            _ = try compat.net.remainingMs(deadline);
            std.Thread.yield() catch {};
        }
        if (complete_request) {
            try compat.net.waitSocketUntil(client, @intCast(compat.poll.POLL.IN), deadline);
            var bytes: [512]u8 = undefined;
            try std.testing.expect(try compat.net.recv(client, &bytes, 0) > 0);
        }
        const stopped_at = compat.time.monotonicNs();
        stopped = true;
        try server.deinit();
        try std.testing.expect(compat.time.monotonicNs() - stopped_at < 2 * std.time.ns_per_s);
        try std.testing.expectEqual(@as(usize, 1), attempts.load(.monotonic));
    }
}

test "resource HTTP fixture: a peer closing an incomplete request does not discard later scripts" {
    var attempts = std.atomic.Value(usize).init(0);
    var server = try Server.init(std.testing.allocator, &.{ response, response }, &.{ 0, 0 }, &attempts);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
    {
        const first = try connect(server.port);
        defer compat.socket.close(first);
        try stream_io.sendAll(first, "GET / HTTP/1.1\r\n", compat.net.makeDeadlineNs(1000));
    }
    const second = try connect(server.port);
    defer compat.socket.close(second);
    const deadline = compat.net.makeDeadlineNs(1000);
    try stream_io.sendAll(second, "GET / HTTP/1.1\r\nHost: local\r\n\r\n", deadline);
    var actual: [response.len]u8 = undefined;
    try stream_io.recvExact(second, &actual, deadline);
    try std.testing.expectEqualStrings(response, &actual);
    try std.testing.expectEqual(@as(usize, 2), attempts.load(.monotonic));
}

test "resource HTTP fixture: shutdown reports unexpected request failures after releasing ownership" {
    var server = try Server.init(std.testing.allocator, &.{response}, &.{0}, null);
    var stopped = false;
    defer if (!stopped) server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
    const client = try connect(server.port);
    defer compat.socket.close(client);
    const deadline = compat.net.makeDeadlineNs(1000);
    const oversized: [4096]u8 = @splat('x');
    try stream_io.sendAll(client, &oversized, deadline);
    try compat.net.waitSocketUntil(client, @intCast(compat.poll.POLL.IN), deadline);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try compat.net.recv(client, &byte, 0));
    stopped = true;
    try std.testing.expectError(error.RequestTooLarge, server.deinit());
}
