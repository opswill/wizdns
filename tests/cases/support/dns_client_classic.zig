// Test support for dns client classic.

const std = @import("std");
const dns_query_client = @import("../../support/dns/dns_query_client.zig");
const runtime = @import("dns_client_runtime.zig");
const http1 = @import("wizdns").wire.http1;

const LoopbackTlsClient = struct {
    sockfd: runtime.socket.socket_t,
    tls_ctx: runtime.tls_context.TLSContext,
    tls_session: runtime.tls_context.TLSSession,

    fn init(allocator: std.mem.Allocator, port: u16, handshake_timeout_ms: u64) !LoopbackTlsClient {
        const sockfd = try runtime.connectLoopbackTcp(port, 2000, null);
        errdefer runtime.socket.close(sockfd);

        var tls_ctx = try runtime.tls_context.TLSContext.init(allocator, .{
            .insecure_skip_verify = true,
            .min_version = .tls_1_2,
        }, false);
        errdefer tls_ctx.deinit();

        var tls_session = try runtime.tls_context.TLSSession.init(&tls_ctx, sockfd, null);
        errdefer tls_session.deinit();
        try runtime.transport_io.tlsHandshakeClient(&tls_session, handshake_timeout_ms);

        return .{ .sockfd = sockfd, .tls_ctx = tls_ctx, .tls_session = tls_session };
    }

    fn deinit(self: *LoopbackTlsClient) void {
        self.tls_session.deinit();
        self.tls_ctx.deinit();
        runtime.socket.close(self.sockfd);
    }
};

fn expectQueryResponse(resp: []const u8, qname: []const u8, expected_rcode: u4, id: u16) !void {
    const allocator = std.testing.allocator;
    const query = try runtime.buildDnsQuery(allocator, id, qname, 1);
    defer allocator.free(query);
    const validation = runtime.dns.response_validation;
    const rcode = try validation.validateResponseMatchesExpectation(resp, try validation.queryExpectation(query));
    if (rcode != expected_rcode) return error.UnexpectedDnsRcode;
}

fn buildDohGetRequest(allocator: std.mem.Allocator, qname: []const u8, id: u16, connection_value: []const u8) ![]u8 {
    const query = try runtime.buildDnsQuery(allocator, id, qname, 1);
    defer allocator.free(query);

    const encoder = std.base64.url_safe_no_pad.Encoder;
    const enc = try allocator.alloc(u8, encoder.calcSize(query.len));
    defer allocator.free(enc);
    _ = encoder.encode(enc, query);

    return allocator.print(
        "GET /dns-query?dns={s} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/dns-message\r\nConnection: {s}\r\n\r\n",
        .{ enc, connection_value },
    );
}

pub fn readDohHttp1Response(tls_session: *runtime.tls_context.TLSSession, qname: []const u8, expected_rcode: u4, id: u16, timeout_ms: u32) !void {
    const allocator = std.testing.allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);

    var header_end: ?usize = null;
    var want_body: ?usize = null;
    const dl = runtime.net.makeDeadlineNs(timeout_ms);
    const ev_read: u32 = @intCast(runtime.poll.POLL.IN);
    const ev_write: u32 = @intCast(runtime.poll.POLL.OUT);

    while (true) {
        if (header_end != null and want_body != null) {
            const total_need = header_end.? + want_body.?;
            if (buf.items.len > total_need) return error.InvalidResponse;
            if (buf.items.len == total_need) break;
        }

        var tmpb: [2048]u8 = undefined;
        const n = tls_session.read(tmpb[0..]) catch |err| switch (err) {
            error.WouldBlockRead => {
                try runtime.net.waitSocketUntil(tls_session.socket_fd, ev_read, dl);
                continue;
            },
            error.WouldBlockWrite => {
                try runtime.net.waitSocketUntil(tls_session.socket_fd, ev_write, dl);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        try buf.appendSlice(allocator, tmpb[0..n]);

        if (header_end == null) {
            if (try http1.findHeaderBlockEnd(buf.items)) |end| {
                header_end = end;
                const head = try http1.parseResponseHead(buf.items[0 .. end - 4]);
                if (head.status_code != 200) return error.UnexpectedHttpStatus;
                if (try http1.usesChunkedTransferEncoding(head.headers)) return error.UnsupportedTransferEncoding;
                want_body = try http1.parseContentLength(head.headers) orelse return error.MissingContentLength;
                if (want_body.? > runtime.dns.framing.MAX_PAYLOAD_BYTES) return error.PayloadTooLarge;
            }
        }
    }

    const body = buf.items[header_end.? .. header_end.? + want_body.?];
    try expectQueryResponse(body, qname, expected_rcode, id);
}

fn allocLengthPrefixedQuery(allocator: std.mem.Allocator, qname: []const u8, id: u16) ![]u8 {
    const payload = try runtime.buildDnsQuery(allocator, id, qname, 1);
    defer allocator.free(payload);

    const framed = try allocator.alloc(u8, 2 + payload.len);
    std.mem.writeInt(u16, framed[0..2], @intCast(payload.len), .big);
    @memcpy(framed[2..], payload);
    return framed;
}

fn readTcpDnsResponse(sockfd: runtime.socket.socket_t, qname: []const u8, expected_rcode: u4, id: u16) !void {
    const allocator = std.testing.allocator;
    const deadline = runtime.net.makeDeadlineNs(2000);
    var len_buf: [2]u8 = undefined;
    try runtime.recvExact(sockfd, len_buf[0..], deadline);
    const resp_len: usize = std.mem.readInt(u16, len_buf[0..2], .big);
    if (resp_len < 12) return error.InvalidPacket;

    const resp = try allocator.alloc(u8, resp_len);
    defer allocator.free(resp);
    try runtime.recvExact(sockfd, resp, deadline);
    return expectQueryResponse(resp, qname, expected_rcode, id);
}

fn readTlsDnsResponse(tls_session: *runtime.tls_context.TLSSession, qname: []const u8, expected_rcode: u4, id: u16, timeout_ms: u64) !void {
    const allocator = std.testing.allocator;
    var len_buf: [2]u8 = undefined;
    const deadline = runtime.net.makeDeadlineNs(timeout_ms);
    try runtime.tlsReadExact(tls_session, len_buf[0..], deadline);
    const resp_len: usize = std.mem.readInt(u16, len_buf[0..2], .big);
    if (resp_len < 12) return error.InvalidPacket;

    const resp = try allocator.alloc(u8, resp_len);
    defer allocator.free(resp);
    try runtime.tlsReadExact(tls_session, resp, deadline);
    return expectQueryResponse(resp, qname, expected_rcode, id);
}

pub fn queryDnsOverUdpExpectRcode(port: u16, qname: []const u8, expected_rcode: u4, id: u16) !void {
    return queryDnsOverUdpExpectRcodeWithTimeout(port, qname, expected_rcode, id, 5000);
}

pub fn queryDnsOverUdpExpectRcodeWithTimeout(port: u16, qname: []const u8, expected_rcode: u4, id: u16, timeout_ms: u32) !void {
    const response = try dns_query_client.queryDnsOverUdp(port, qname, 1, id, timeout_ms, std.testing.allocator);
    defer std.testing.allocator.free(response);
    return expectQueryResponse(response, qname, expected_rcode, id);
}

pub fn queryDnsOverTcpExpectRcode(port: u16, qname: []const u8, expected_rcode: u4, id: u16) !void {
    const allocator = std.testing.allocator;
    const framed = try allocLengthPrefixedQuery(allocator, qname, id);
    defer allocator.free(framed);

    const sockfd = try runtime.connectLoopbackTcp(port, 2000, null);
    defer runtime.socket.close(sockfd);
    try runtime.sendAll(sockfd, framed, runtime.net.makeDeadlineNs(2000));
    return readTcpDnsResponse(sockfd, qname, expected_rcode, id);
}

pub fn queryDnsOverTcpTwiceExpectRcode(port: u16, first_qname: []const u8, second_qname: []const u8, expected_rcode: u4, first_id: u16, second_id: u16) !void {
    const allocator = std.testing.allocator;
    const first = try allocLengthPrefixedQuery(allocator, first_qname, first_id);
    defer allocator.free(first);
    const second = try allocLengthPrefixedQuery(allocator, second_qname, second_id);
    defer allocator.free(second);

    const sockfd = try runtime.connectLoopbackTcp(port, 2000, null);
    defer runtime.socket.close(sockfd);

    try runtime.sendAll(sockfd, first, runtime.net.makeDeadlineNs(2000));
    try readTcpDnsResponse(sockfd, first_qname, expected_rcode, first_id);
    try runtime.sendAll(sockfd, second, runtime.net.makeDeadlineNs(2000));
    return readTcpDnsResponse(sockfd, second_qname, expected_rcode, second_id);
}

pub fn queryDnsOverDotExpectRcode(port: u16, qname: []const u8, expected_rcode: u4, id: u16) !void {
    const allocator = std.testing.allocator;
    const framed = try allocLengthPrefixedQuery(allocator, qname, id);
    defer allocator.free(framed);

    var conn = try LoopbackTlsClient.init(allocator, port, 2000);
    defer conn.deinit();

    try runtime.transport_io.tlsWriteAll(&conn.tls_session, framed, 2000);
    return readTlsDnsResponse(&conn.tls_session, qname, expected_rcode, id, 2000);
}

pub fn queryDnsOverDotPipelinedExpectRcode(port: u16, first_qname: []const u8, second_qname: []const u8, expected_rcode: u4, first_id: u16, second_id: u16) !void {
    const allocator = std.testing.allocator;
    const first = try allocLengthPrefixedQuery(allocator, first_qname, first_id);
    defer allocator.free(first);
    const second = try allocLengthPrefixedQuery(allocator, second_qname, second_id);
    defer allocator.free(second);

    var conn = try LoopbackTlsClient.init(allocator, port, 2000);
    defer conn.deinit();

    const pipelined = try allocator.alloc(u8, first.len + second.len);
    defer allocator.free(pipelined);
    @memcpy(pipelined[0..first.len], first);
    @memcpy(pipelined[first.len..], second);
    try runtime.transport_io.tlsWriteAll(&conn.tls_session, pipelined, 2000);
    try readTlsDnsResponse(&conn.tls_session, first_qname, expected_rcode, first_id, 2000);
    return readTlsDnsResponse(&conn.tls_session, second_qname, expected_rcode, second_id, 2000);
}

pub fn queryDnsOverStreamBurstExpectRcode(comptime encrypted: bool, port: u16, qname: []const u8, count: usize, expected_rcode: u4) !void {
    const a = std.testing.allocator;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    for (0..count) |i| {
        const framed = try allocLengthPrefixedQuery(a, qname, @intCast(i + 1));
        defer a.free(framed);
        try wire.appendSlice(a, framed);
    }
    const prime = try allocLengthPrefixedQuery(a, qname, 0);
    defer a.free(prime);
    if (encrypted) {
        var conn = try LoopbackTlsClient.init(a, port, 2000);
        defer conn.deinit();
        try runtime.transport_io.tlsWriteAll(&conn.tls_session, prime, 2000);
        try readTlsDnsResponse(&conn.tls_session, qname, expected_rcode, 0, 2000);
        try runtime.transport_io.tlsWriteAll(&conn.tls_session, wire.items, 2000);
        for (0..count) |i| try readTlsDnsResponse(&conn.tls_session, qname, expected_rcode, @intCast(i + 1), 2000);
    } else {
        const socket = try runtime.connectLoopbackTcp(port, 2000, null);
        defer runtime.socket.close(socket);
        try runtime.sendAll(socket, prime, runtime.net.makeDeadlineNs(2000));
        try readTcpDnsResponse(socket, qname, expected_rcode, 0);
        try runtime.sendAll(socket, wire.items, runtime.net.makeDeadlineNs(2000));
        for (0..count) |i| try readTcpDnsResponse(socket, qname, expected_rcode, @intCast(i + 1));
    }
}

pub fn queryDnsOverDohExpectRcode(port: u16, qname: []const u8, expected_rcode: u4, id: u16) !void {
    const allocator = std.testing.allocator;
    var conn = try LoopbackTlsClient.init(allocator, port, 3000);
    defer conn.deinit();

    const req = try buildDohGetRequest(allocator, qname, id, "close");
    defer allocator.free(req);
    try runtime.transport_io.tlsWriteAll(&conn.tls_session, req, 3000);
    return readDohHttp1Response(&conn.tls_session, qname, expected_rcode, id, 3000);
}

pub fn queryDnsOverDohKeepAliveTwiceExpectRcode(port: u16, first_qname: []const u8, second_qname: []const u8, expected_rcode: u4, first_id: u16, second_id: u16) !void {
    const allocator = std.testing.allocator;
    var conn = try LoopbackTlsClient.init(allocator, port, 3000);
    defer conn.deinit();

    // 中文说明：第一条请求显式 keep-alive，第二条请求再带 close，
    // 这样可以稳定覆盖同一条 H1/TLS 连接的“响应完成后继续读下一请求”路径。
    const first_req = try buildDohGetRequest(allocator, first_qname, first_id, "keep-alive");
    defer allocator.free(first_req);
    try runtime.transport_io.tlsWriteAll(&conn.tls_session, first_req, 3000);
    try readDohHttp1Response(&conn.tls_session, first_qname, expected_rcode, first_id, 3000);

    const second_req = try buildDohGetRequest(allocator, second_qname, second_id, "close");
    defer allocator.free(second_req);
    try runtime.transport_io.tlsWriteAll(&conn.tls_session, second_req, 3000);
    try readDohHttp1Response(&conn.tls_session, second_qname, expected_rcode, second_id, 3000);
}
