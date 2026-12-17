// HTTP fixture clients reject short status lines and bound stalled peers with one request deadline.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const socket = compat.socket;
const net = compat.net;
const client = @import("../../support/core/http_client.zig");

const Server = struct {
    listener: socket.socket_t,
    port: u16,
    response: ?[]const u8,
    release: std.Io.Event = .unset,
    failure: ?anyerror = null,
    request: [1024]u8 = undefined,
    request_len: usize = 0,

    fn init(response: ?[]const u8) !Server {
        const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
        errdefer socket.close(listener);
        var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.bind(listener, address.sockaddrConst(), address.getOsSockLen());
        try socket.listen(listener, 1);
        try socket.getsockname(listener, address.sockaddrMut(), &address.len);
        return .{ .listener = listener, .port = address.getPort(), .response = response };
    }
    fn run(self: *Server) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }
    fn serve(self: *Server) !void {
        const deadline = net.makeDeadlineNs(10000);
        try net.waitSocketUntil(self.listener, @intCast(compat.poll.POLL.IN), deadline);
        const peer = try socket.accept(self.listener, null, null);
        defer socket.close(peer);
        try socket.setNonBlocking(peer, true);
        var request: [1024]u8 = undefined;
        var used: usize = 0;
        while (std.mem.find(u8, request[0..used], "\r\n\r\n") == null) {
            if (used == request.len) return error.RequestTooLarge;
            try net.waitSocketUntil(peer, @intCast(compat.poll.POLL.IN), deadline);
            const n = net.recv(peer, request[used..], 0) catch |err| switch (err) {
                error.WouldBlock, error.Interrupted => continue,
                else => return err,
            };
            if (n == 0) return error.ConnectionClosed;
            used += n;
        }
        @memcpy(self.request[0..used], request[0..used]);
        self.request_len = used;
        if (self.response) |response| {
            var sent: usize = 0;
            while (sent < response.len) {
                try net.waitSocketUntil(peer, @intCast(compat.poll.POLL.OUT), deadline);
                const n = net.send(peer, response[sent..], 0) catch |err| switch (err) {
                    error.WouldBlock, error.Interrupted => continue,
                    else => return err,
                };
                if (n == 0) return error.ConnectionClosed;
                sent += n;
            }
        } else try self.release.wait(std.testing.io);
    }
};

test "HTTP fixture client uses production header and framing validation" {
    const Case = struct { response: []const u8, valid: bool };
    for ([_]Case{
        .{ .response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", .valid = true },
        .{ .response = "HTTP/1.0 200 OK\r\n\r\nok", .valid = true },
        .{ .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", .valid = true },
        .{ .response = "HTTP/1.1 \r\n\r\n", .valid = false },
        .{ .response = "HTTP/1.1 +20 OK\r\n\r\nok", .valid = false },
        .{ .response = "HTTP/1.1 200x\r\n\r\nok", .valid = false },
        .{ .response = "HTTP/1.1 200 OK\r\nBroken-Header\r\n\r\nok", .valid = false },
        .{ .response = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok", .valid = false },
        .{ .response = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nok", .valid = false },
        .{ .response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok", .valid = false },
        .{ .response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nok", .valid = false },
        .{ .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n", .valid = false },
        .{ .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nextra", .valid = false },
    }) |case| {
        var server = try Server.init(case.response);
        defer socket.close(server.listener);
        const thread = try std.Thread.spawn(.{}, Server.run, .{&server});
        {
            defer thread.join();
            if (case.valid) {
                var result = try client.httpGet(server.port, "/health", 5000, std.testing.allocator);
                defer result.deinit(std.testing.allocator);
                try std.testing.expectEqual(@as(u16, 200), result.status_code);
                try std.testing.expectEqualStrings("ok", result.body);
            } else try std.testing.expectError(error.InvalidHttpResponse, client.httpGet(server.port, "/health", 5000, std.testing.allocator));
        }
        try std.testing.expect(server.failure == null);
    }
}

test "HTTP fixture client times out while the connected peer remains open" {
    var server = try Server.init(null);
    defer socket.close(server.listener);
    const thread = try std.Thread.spawn(.{}, Server.run, .{&server});
    {
        defer thread.join();
        defer server.release.set(std.testing.io);
        try std.testing.expectError(error.Timeout, client.httpGet(server.port, "/health", 1000, std.testing.allocator));
    }
    try std.testing.expect(server.failure == null);
}

test "HTTP fixture client preserves the request target and non-default authority" {
    const allocator = std.testing.allocator;
    var server = try Server.init("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    defer socket.close(server.listener);
    const thread = try std.Thread.spawn(.{}, Server.run, .{&server});
    {
        defer thread.join();
        var response = try client.httpGet(server.port, "/health?probe=fixture%20data&v=1", 5000, allocator);
        defer response.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), response.status_code);
        try std.testing.expectEqualStrings("ok", response.body);
    }
    try std.testing.expect(server.failure == null);
    const request = server.request[0..server.request_len];
    try std.testing.expect(std.mem.startsWith(u8, request, "GET /health?probe=fixture%20data&v=1 HTTP/1.1\r\n"));
    const end = std.mem.indexOf(u8, request, "\r\n") orelse return error.InvalidHttpRequest;
    const headers = request[end + 2 ..];
    var buffer: [64]u8 = undefined;
    const authority = if (server.port == 80) "127.0.0.1" else try std.fmt.bufPrint(&buffer, "127.0.0.1:{d}", .{server.port});
    const wire = @import("wizdns").wire.http1;
    try std.testing.expectEqualStrings(authority, wire.findHeaderValue(headers, "Host") orelse return error.MissingHost);
    try std.testing.expectEqualStrings("close", wire.findHeaderValue(headers, "Connection") orelse return error.MissingConnection);
}
