// Real stream listener send saturation recovers, survives peer close, and shuts down while blocked.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const Connection = @import("../support/tls_connection.zig").Connection;
const queries = 128;

fn submit(conn: *Connection, dot: bool) !void {
    var batch: std.ArrayList(u8) = .empty;
    defer batch.deinit(std.testing.allocator);
    for (0..queries) |i| {
        const packet = try runtime.buildDnsQuery(std.testing.allocator, @intCast(1000 + i), "payload.owner.test", 16);
        defer std.testing.allocator.free(packet);
        if (dot) {
            var prefix: [2]u8 = undefined;
            std.mem.writeInt(u16, &prefix, @intCast(packet.len), .big);
            try batch.appendSlice(std.testing.allocator, &prefix);
        } else {
            const header = try std.testing.allocator.print("POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: {d}\r\n\r\n", .{packet.len});
            defer std.testing.allocator.free(header);
            try batch.appendSlice(std.testing.allocator, header);
        }
        try batch.appendSlice(std.testing.allocator, packet);
    }
    try conn.send(batch.items);
}
fn readBody(conn: *Connection, dot: bool, bytes: []u8, drain_deadline: u64) ![]const u8 {
    const deadline = @min(drain_deadline, runtime.net.makeDeadlineNs(5000).?);
    var length: usize = 0;
    if (dot) {
        var prefix: [2]u8 = undefined;
        try runtime.tlsReadExact(&conn.session, &prefix, deadline);
        length = std.mem.readInt(u16, &prefix, .big);
    } else {
        var header: [1024]u8 = undefined;
        var used: usize = 0;
        while (used < header.len) {
            try runtime.tlsReadExact(&conn.session, header[used..][0..1], deadline);
            used += 1;
            if (std.mem.endsWith(u8, header[0..used], "\r\n\r\n")) break;
        }
        const http1 = @import("wizdns").wire.http1;
        const end = (try http1.findHeaderBlockEnd(header[0..used])) orelse return error.IncompleteHeader;
        const head = try http1.parseResponseHead(header[0 .. end - 4]);
        try std.testing.expectEqual(@as(u16, 200), head.status_code);
        if (try http1.usesChunkedTransferEncoding(head.headers)) return error.UnsupportedTransferEncoding;
        length = (try http1.parseContentLength(head.headers)) orelse return error.MissingContentLength;
    }
    try std.testing.expect(length > 32768 and length <= bytes.len);
    try runtime.tlsReadExact(&conn.session, bytes[0..length], deadline);
    return bytes[0..length];
}
fn run(force_poll: bool) !void {
    try process_trace.requireSupported(); // Linux strace is also required for non-injected observation.
    const allocator = std.testing.allocator;
    const entry = try allocator.print("{{\"name\":\"payload.owner.test\",\"type\":\"TXT\",\"data\":\"{s}\",\"ttl\":60}}", .{@as([255]u8, @splat('x'))});
    defer allocator.free(entry);
    const entries: [160][]const u8 = @splat(entry);
    const answers = try std.mem.join(allocator, ",", &entries);
    defer allocator.free(answers);
    for ([_]bool{ false, true }) |dot| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        var port: u16 = 0;
        var health_port: u16 = 0;
        const cfg = try allocator.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
            \\"listeners":[{{"name":"slow","protocol":"{s}","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["{s}"]}}}},
            \\{{"name":"health","protocol":"doh","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2"]}}}}],
            \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
            \\"rules":[{{"name":"payload","request":[{{"match":{{"qname":{{"full":["payload.owner.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR","answer":[{s}]}}}}]}}]}},
            \\{{"name":"health","request":[{{"match":{{"qname":{{"full":["health.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{ if (dot) "dot" else "doh", port, if (dot) "dot" else "http/1.1", health_port, answers });
        defer allocator.free(cfg);
        var child = try process.spawnWithConfigObservedSend(&tmp, "config.json", cfg, force_poll);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        port = try process.listenerPort(&tmp, "dns.log", "slow");
        health_port = try process.listenerPort(&tmp, "dns.log", "health");
        for (0..3) |phase| {
            var conn = try Connection.initWithReceiveBuffer(port, if (dot) "dot" else "http/1.1", 16384);
            defer conn.deinit();
            const start = try process_trace.traceSize(&tmp, "config.json.send.trace");
            try submit(&conn, dot);
            try process_trace.waitBlocked(&tmp, "config.json.send.trace", start, port);
            try clients.queryDnsOverDohH2ExpectRcode(health_port, "health.owner.test", 3, 210);
            if (phase == 0) {
                try runtime.socket.setRecvBufferBytes(conn.session.socket_fd, 1024 * 1024);
                var buffer: [65535]u8 = undefined;
                const deadline = runtime.time.monotonicNs() + 30 * std.time.ns_per_s;
                for (0..queries) |i| {
                    if (runtime.time.monotonicNs() >= deadline) return error.DrainTimeout;
                    const body = try readBody(&conn, dot, &buffer, deadline);
                    const query = try runtime.buildDnsQuery(allocator, @intCast(1000 + i), "payload.owner.test", 16);
                    defer allocator.free(query);
                    try @import("../../support/asserts/dns_packet_asserts.zig").expectTxtAnswers(body, query, 160, 60, &@as([255]u8, @splat('x')));
                }
            } else if (phase == 2) try process.stopGracefully(&child);
            // Phase 1 drops a genuinely blocked peer; the next iteration must remain usable.
        }
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    }
}
test "case: real HTTP1 and DoT send saturation recovers closes and stops" {
    try run(false);
}
test "case: poll real HTTP1 and DoT send saturation recovers closes and stops" {
    try run(true);
}
