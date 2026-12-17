// Local process contract tests for case dns stream connection reuse.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_classic = @import("../support/dns_client_classic.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const process_runner = @import("../../support/core/process_runner.zig");

fn allocReplyConfig(allocator: std.mem.Allocator, protocol: []const u8, listen_port: u16, tls_suffix: []const u8, workers: usize) ![]u8 {
    return allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [
        \\    {{
        \\      "name": "case-{s}",
        \\      "protocol": "{s}",
        \\      "port": {d},
        \\      "address": "127.0.0.1", "worker_count": {d}{s}
        \\    }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "reply",
        \\      "request": [
        \\        {{
        \\          "match": {{ "qname": {{ "suffix": [".stream.case.test"] }} }},
        \\          "actions": [
        \\            {{ "reply": {{ "rcode": "NOERROR", "answer": [{{ "type": "A", "ttl": 60, "data": "10.0.0.9" }}] }} }}
        \\          ]
        \\        }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    ,
        .{ protocol, protocol, listen_port, workers, tls_suffix },
    );
}

test "case: tcp listener reuses one connection for repeated dns queries" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var listen_port: u16 = 0;
    const cfg = try allocReplyConfig(std.testing.allocator, "tcp", listen_port, "", 2);
    defer std.testing.allocator.free(cfg);
    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);

    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "case-tcp");
    try dns_client_classic.queryDnsOverTcpTwiceExpectRcode(
        listen_port,
        "first.tcp.stream.case.test",
        "second.tcp.stream.case.test",
        0,
        0xC101,
        0xC102,
    );
}

test "case: dot listener drains pipelined dns queries from one tls record" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var listen_port: u16 = 0;
    const cfg = try allocReplyConfig(std.testing.allocator, "dot", listen_port, ", \"tls\": { \"cert_file\": \"server.crt\", \"key_file\": \"server.key\" }", 2);
    defer std.testing.allocator.free(cfg);
    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);

    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "case-dot");
    try dns_client_classic.queryDnsOverDotPipelinedExpectRcode(
        listen_port,
        "first.dot.stream.case.test",
        "second.dot.stream.case.test",
        0,
        0xD701,
        0xD702,
    );
}

fn burst(comptime force_poll: bool) !void {
    inline for (.{ false, true }) |encrypted| for ([_]usize{ 1, 2, 4 }) |workers| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        const protocol = if (encrypted) "dot" else "tcp";
        const suffix = if (encrypted) ",\"tls\":{\"cert_file\":\"server.crt\",\"key_file\":\"server.key\"}" else "";
        const config = try allocReplyConfig(std.testing.allocator, protocol, 0, suffix, workers);
        defer std.testing.allocator.free(config);
        const spawn = if (force_poll) process_runner.spawnWithConfigPoll else process_runner.spawnWithConfig;
        var child = try spawn(&tmp, "config.json", config);
        defer process_runner.cleanupChild(&child);
        try process_runner.waitForStartup(&tmp, "dns.log");
        const port = try process_runner.listenerPort(&tmp, "dns.log", "case-" ++ protocol);
        try dns_client_classic.queryDnsOverStreamBurstExpectRcode(encrypted, port, "burst.stream.case.test", 130, 0);
        try process_runner.stopGracefully(&child);
        if (force_poll) try process_runner.expectPollBackend(&tmp, "dns.log");
    };
}

test "case: DNS stream buffered burst advances beyond one owner batch without new input" {
    try burst(false);
}

test "case: poll DNS stream buffered burst advances beyond one owner batch without new input" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    try burst(true);
}
