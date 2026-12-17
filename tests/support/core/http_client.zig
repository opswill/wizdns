// Shared HTTP/1.1 test client reusing compat.net.sendAll and wire.http1 validation.

const std = @import("std");
const wizdns = @import("wizdns");

const socket = wizdns.platform.compat.socket;
const net = wizdns.platform.compat.net;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const http1 = wizdns.wire.http1;

pub const HttpResponse = struct {
    status_code: u16,
    body: []u8,

    pub fn deinit(self: *HttpResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
    }
};

pub fn httpGet(port: u16, path: []const u8, timeout_ms: u32, allocator: std.mem.Allocator) !HttpResponse {
    std.debug.assert(timeout_ms > 0);
    const sockfd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(sockfd);
    const deadline = net.makeDeadlineNs(timeout_ms);

    var dest = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    socket.connect(sockfd, dest.sockaddrConst(), dest.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        else => return err,
    };
    try net.waitConnect(sockfd, deadline);

    const request = try allocator.print(
        "GET {s} HTTP/1.1\r\nHost: {f}\r\nConnection: close\r\n\r\n",
        .{ path, wizdns.wire.http_authority{ .host = "127.0.0.1", .port = port, .default_port = 80 } },
    );
    defer allocator.free(request);

    try net.sendAll(sockfd, request, deadline);

    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(allocator);

    var chunk: [2048]u8 = undefined;
    var header_end: ?usize = null;
    while (true) {
        try net.waitSocketUntil(sockfd, @intCast(wizdns.platform.compat.poll.POLL.IN), deadline);
        const n = net.recv(sockfd, chunk[0..], 0) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            else => return err,
        };
        if (n == 0) break;
        try buf.appendSlice(allocator, chunk[0..n]);
        if (header_end == null) header_end = http1.findHeaderBlockEnd(buf.items) catch return error.InvalidHttpResponse;
    }

    const end = header_end orelse return error.InvalidHttpResponse;
    const head = http1.parseResponseHead(buf.items[0 .. end - 4]) catch return error.InvalidHttpResponse;
    const body = buf.items[end..];
    const length = http1.parseContentLength(head.headers) catch return error.InvalidHttpResponse;
    const chunked = http1.usesChunkedTransferEncoding(head.headers) catch return error.InvalidHttpResponse;
    if (chunked and length != null) return error.InvalidHttpResponse;
    if (length) |expected| if (body.len != expected) return error.InvalidHttpResponse;
    if (chunked) {
        const message_end = http1.findChunkedMessageEnd(body) catch return error.InvalidHttpResponse;
        if (message_end == null or message_end.? != body.len) return error.InvalidHttpResponse;
    }
    return .{
        .status_code = head.status_code,
        .body = if (chunked) try http1.decodeChunkedBody(allocator, body) else try allocator.dupe(u8, body),
    };
}
