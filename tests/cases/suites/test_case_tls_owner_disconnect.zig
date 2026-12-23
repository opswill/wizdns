// Real TLS owners retain partial requests and cancel admitted queries without blocking other clients.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");

const Connection = @import("../support/tls_connection.zig").Connection;

fn runDisconnects(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);
    var doh_port: u16 = 0;
    var dot_port: u16 = 0;
    const blackhole = try runtime.socket.socketNonBlockingCloseOnExec(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
    defer runtime.socket.close(blackhole);
    var upstream_address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try runtime.socket.bind(blackhole, upstream_address.sockaddrConst(), upstream_address.getOsSockLen());
    try runtime.socket.getsockname(blackhole, upstream_address.sockaddrMut(), &upstream_address.len);
    const cfg = try allocator.print(
        \\{{"global":{{"log":{{"level":"debug","output":"dns.log"}}}},
        \\"listeners":[
        \\{{"name":"doh","protocol":"doh","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2","http/1.1"]}}}},
        \\{{"name":"dot","protocol":"dot","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["dot"]}}}}],
        \\"upstreams":[{{"server":{{"name":"blackhole","protocol":"udp","address":"127.0.0.1","port":{d},"timeout":60000}}}}],
        \\"rules":[{{"name":"health","request":[{{"match":{{"qname":{{"full":["health.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{ doh_port, dot_port, upstream_address.getPort() });
    defer allocator.free(cfg);
    var child = try spawn(&tmp, "config.json", cfg);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    doh_port = try process.listenerPort(&tmp, "dns.log", "doh");
    dot_port = try process.listenerPort(&tmp, "dns.log", "dot");
    try clients.queryDnsOverDohH2ExpectRcode(doh_port, "health.owner.test", 3, 1);
    const partials = [_]struct { alpn: []const u8, bytes: []const u8, dot: bool = false }{
        .{ .alpn = "http/1.1", .bytes = "POST /dns-query HTTP/1.1\r\nHost: local" },
        .{ .alpn = "http/1.1", .bytes = "POST /dns-query HTTP/1.1\r\nHost: local\r\nContent-Type: application/dns-message\r\nContent-Length: 39\r\n\r\n\x12\x34" },
        .{ .alpn = "h2", .bytes = "PRI * HTTP/2.0\r\n" },
        .{ .alpn = "dot", .bytes = "\x00", .dot = true },
        .{ .alpn = "dot", .bytes = "\x00\x27\x12\x34", .dot = true },
    };
    for (partials, 0..) |partial, index| {
        {
            var conn = try Connection.init(if (partial.dot) dot_port else doh_port, partial.alpn);
            defer conn.deinit();
            try conn.send(partial.bytes);
            try clients.queryDnsOverDohH2ExpectRcode(doh_port, "health.owner.test", 3, @intCast(10 + index));
        }
        try clients.queryDnsOverDohH2ExpectRcode(doh_port, "health.owner.test", 3, @intCast(20 + index));
    }
    const query = try runtime.buildDnsQuery(allocator, 0x2345, "pending.owner.test", 1);
    defer allocator.free(query);
    for ([_]bool{ false, true }) |dot| {
        {
            var conn = try Connection.init(if (dot) dot_port else doh_port, if (dot) "dot" else "http/1.1");
            defer conn.deinit();
            if (dot) {
                var prefix: [2]u8 = undefined;
                std.mem.writeInt(u16, &prefix, @intCast(query.len), .big);
                try conn.send(&prefix);
            } else {
                const headers = try allocator.print("POST /dns-query?token=private-doh-marker HTTP/1.1\r\nHost: local\r\nContent-Type: application/dns-message\r\nContent-Length: {d}\r\n\r\n", .{query.len});
                defer allocator.free(headers);
                try conn.send(headers);
            }
            try conn.send(query);
            try runtime.net.waitReadable(blackhole, 3000);
            var packet: [512]u8 = undefined;
            const n = try runtime.net.recv(blackhole, &packet, 0);
            try std.testing.expectEqual(query.len, n);
            try std.testing.expectEqualSlices(u8, query[2..], packet[2..n]);
            try clients.queryDnsOverDohH2ExpectRcode(doh_port, "health.owner.test", 3, 30);
        }
        try clients.queryDnsOverDohH2ExpectRcode(doh_port, "health.owner.test", 3, 31);
    }
    try @import("../support/multiplexed_cancel.zig").verify(doh_port, blackhole, .doh2, &child);
    const log = try tmp.dir().readFileAlloc(std.testing.io, "dns.log", allocator, .limited(1024 * 1024));
    defer allocator.free(log);
    try std.testing.expect(std.mem.find(u8, log, "private-doh-marker") == null);
    try std.testing.expect(std.mem.find(u8, log, "path_prefix=") == null);
    for ([_][]const u8{ "protocol=http1 peer=", "protocol=http2 peer=" }) |protocol| {
        try std.testing.expect(std.mem.find(u8, log, protocol) != null);
    }
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
}

test "case: TLS partial requests and abandoned upstream queries leave other owners usable" {
    try runDisconnects(false);
}

test "case: poll fallback TLS partial requests and abandoned upstream queries leave other owners usable" {
    try process_trace.requireSupported();
    try runDisconnects(true);
}
