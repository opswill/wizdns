// Real DoQ listener honors stream/connection credit through recovery, cancel, reuse and stop.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const flow = @import("../support/quic_flow_peer.zig");

fn run(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    const allocator = std.testing.allocator;
    for ([_]bool{ false, true }) |cancel_first| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        var port: u16 = 0;
        const cfg = try allocator.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
            \\"listeners":[{{"name":"doq","protocol":"doq","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key"}}}}],
            \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
            \\"rules":[{{"name":"health","request":[{{"match":{{"qname":{{"full":["health.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{port});
        defer allocator.free(cfg);
        var child = try spawn(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        port = try process.listenerPort(&tmp, "dns.log", "doq");
        const packet = try runtime.buildDnsQuery(allocator, 0, "health.owner.test", 1);
        defer allocator.free(packet);
        const framed = try allocator.alloc(u8, packet.len + 2);
        defer allocator.free(framed);
        std.mem.writeInt(u16, framed[0..2], @intCast(packet.len), .big);
        @memcpy(framed[2..], packet);
        var streams: [3]flow.Stream = @splat(.{});
        const peer = try flow.Peer.init(runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port), .doq, true, null, null);
        defer peer.deinit();
        try peer.submit(&streams[0], framed);
        try peer.submit(&streams[1], framed);
        var deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (streams[0].len < 8 or streams[1].len < 8) try peer.drive(deadline);
        for (streams[0..2]) |stream| {
            try std.testing.expectEqual(@as(usize, 8), stream.len);
            try std.testing.expect(!stream.fin);
        }
        // Two stream windows and the connection's total 16 bytes are exhausted.
        try clients.queryDnsOverDoqExpectRcode(port, "health.owner.test", 3, 210);
        if (cancel_first) try peer.cancel(&streams[0]) else try peer.release(&streams[0]);
        try peer.release(&streams[1]);
        deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (!streams[1].fin or (!cancel_first and !streams[0].fin)) try peer.drive(deadline);
        for (streams[0..2], 0..) |stream, i| {
            try std.testing.expect(stream.closes <= 1);
            if (i == 0 and cancel_first) {
                try std.testing.expectEqual(@as(usize, 8), stream.len);
                try std.testing.expect(!stream.fin);
                continue;
            }
            try std.testing.expectEqual(framed.len, stream.len);
            try std.testing.expectEqualSlices(u8, framed[0..2], stream.bytes[0..2]);
            try std.testing.expectEqualSlices(u8, packet[12..], stream.bytes[14..stream.len]);
            const header = try runtime.dns.parseHeader(stream.bytes[2..stream.len]);
            try runtime.dns.response_validation.validateResponseMatchesQuery(stream.bytes[2..stream.len], packet);
            try std.testing.expectEqual(@as(u16, 0), header.id);
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
        }
        // A reused connection still gives a new stream only its initial 8-byte credit.
        try peer.submit(&streams[2], framed);
        deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (streams[2].len < 8) try peer.drive(deadline);
        try std.testing.expectEqual(@as(usize, 8), streams[2].len);
        try std.testing.expect(!streams[2].fin);
        try clients.queryDnsOverDoqExpectRcode(port, "health.owner.test", 3, 211);
        try process.stopGracefully(&child);
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    }
}

test "case: DoQ exhausted stream and connection credit resumes cancels reuses and stops" {
    try run(false);
}

test "case: poll DoQ exhausted stream and connection credit resumes cancels reuses and stops" {
    try process_trace.requireSupported();
    try run(true);
}
