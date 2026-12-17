// Real DoQ/DoH3 streams isolate cancellation and drain admitted requests on process shutdown.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const cancellation = @import("../support/multiplexed_cancel.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");

const Protocol = @FieldType(runtime.client_mod.protocol.ProtocolConfig, "protocol");

fn runCancellation(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    for ([_]Protocol{ .doq, .doh3 }) |protocol| {
        const allocator = std.testing.allocator;
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        const blackhole = try runtime.socket.socketNonBlockingCloseOnExec(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
        defer runtime.socket.close(blackhole);
        var upstream_address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try runtime.socket.bind(blackhole, upstream_address.sockaddrConst(), upstream_address.getOsSockLen());
        try runtime.socket.getsockname(blackhole, upstream_address.sockaddrMut(), &upstream_address.len);
        var port: u16 = 0;
        const cfg = try allocator.print(
            \\{{"global":{{"log":{{"level":"debug","output":"dns.log"}}}},
            \\"listeners":[{{"name":"quic","protocol":"{s}","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","min_version":"1.3","alpn_protocols":["{s}"]}}}}],
            \\"upstreams":[{{"server":{{"name":"blackhole","protocol":"udp","address":"127.0.0.1","port":{d},"timeout":60000}}}}],
            \\"rules":[{{"name":"health","request":[{{"match":{{"qname":{{"full":["health.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{ if (protocol == .doq) "doq" else "doh", port, if (protocol == .doq) "doq" else "h3", upstream_address.getPort() });
        defer allocator.free(cfg);
        var child = try spawn(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        port = try process.listenerPort(&tmp, "dns.log", "quic");
        if (protocol == .doq) {
            try clients.queryDnsOverDoqExpectRcode(port, "health.owner.test", 3, 1);
        } else {
            try clients.queryDnsOverDoh3ExpectRcode(port, "health.owner.test", 3, 1);
        }
        try cancellation.verify(port, blackhole, protocol, &child);
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    }
}

test "case: DoQ and DoH3 isolate canceled streams and stop with admitted requests" {
    try runCancellation(false);
}

test "case: poll fallback DoQ and DoH3 isolate canceled streams and stop with admitted requests" {
    try process_trace.requireSupported();
    try runCancellation(true);
}
