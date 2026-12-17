// Local process contract tests for case quic listener connection reuse.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_async_protocols = @import("../support/dns_client_async_protocols.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const process_runner = @import("../../support/core/process_runner.zig");

fn allocReplyConfig(allocator: std.mem.Allocator, protocol: []const u8, listen_port: u16, alpn_suffix: []const u8) ![]u8 {
    return allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [
        \\    {{
        \\      "name": "case-quic",
        \\      "protocol": "{s}",
        \\      "port": {d},
        \\      "address": "127.0.0.1",
        \\      "tls": {{ "cert_file": "server.crt", "key_file": "server.key"{s} }}
        \\    }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "reply-twice",
        \\      "request": [
        \\        {{
        \\          "match": {{ "qname": {{ "suffix": [".1lan"] }} }},
        \\          "actions": [
        \\            {{
        \\              "reply": {{
        \\                "rcode": "NOERROR",
        \\                "answer": [
        \\                  {{ "type": "A", "ttl": 60, "data": "10.0.0.99" }}
        \\                ]
        \\              }}
        \\            }}
        \\          ]
        \\        }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    ,
        .{ protocol, listen_port, alpn_suffix },
    );
}

test "case: doq listener reuses one connection for repeated replies" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var listen_port: u16 = 0;
    const cfg = try allocReplyConfig(std.testing.allocator, "doq", listen_port, "");
    defer std.testing.allocator.free(cfg);
    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    var child = try process_runner.spawnWizdns(tmp.dir(), "config.json");
    defer process_runner.cleanupChild(&child);

    const first_qname = "reuse-1.doq.listener.1lan";
    const second_qname = "reuse-2.doq.listener.1lan";
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "case-quic");
    try dns_client_async_protocols.queryDnsOverDoqTwiceExpectRcode(listen_port, first_qname, second_qname, 0, 0xD0A1, 0xD0A2);
    try process_runner.stopGracefully(&child);
}

test "case: doh3 listener reuses one connection for repeated replies" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var listen_port: u16 = 0;
    const cfg = try allocReplyConfig(std.testing.allocator, "doh", listen_port, ", \"min_version\": \"1.3\", \"alpn_protocols\": [\"h3\"]");
    defer std.testing.allocator.free(cfg);
    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    var child = try process_runner.spawnWizdns(tmp.dir(), "config.json");
    defer process_runner.cleanupChild(&child);

    const first_qname = "reuse-1.doh3.listener.1lan";
    const second_qname = "reuse-2.doh3.listener.1lan";
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "case-quic");
    try dns_client_async_protocols.queryDnsOverDoh3TwiceExpectRcode(listen_port, first_qname, second_qname, 0, 0xB301, 0xB302);
    try process_runner.stopGracefully(&child);
}

test "case: doq listener drains many streams on one connection" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var listen_port: u16 = 0;
    const cfg = try allocReplyConfig(std.testing.allocator, "doq", listen_port, "");
    defer std.testing.allocator.free(cfg);
    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    var child = try process_runner.spawnWizdns(tmp.dir(), "config.json");
    defer process_runner.cleanupChild(&child);

    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "case-quic");
    try dns_client_async_protocols.queryDnsOverDoqManyExpectRcode(listen_port, "many.doq", 12, 0, 0xD100);
    try process_runner.stopGracefully(&child);
}

test "case: doh3 listener drains many streams on one connection" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var listen_port: u16 = 0;
    const cfg = try allocReplyConfig(std.testing.allocator, "doh", listen_port, ", \"min_version\": \"1.3\", \"alpn_protocols\": [\"h3\"]");
    defer std.testing.allocator.free(cfg);
    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    var child = try process_runner.spawnWizdns(tmp.dir(), "config.json");
    defer process_runner.cleanupChild(&child);

    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "case-quic");
    try dns_client_async_protocols.queryDnsOverDoh3ManyExpectRcode(listen_port, "many.doh3", 12, 0, 0xB400);
    try process_runner.stopGracefully(&child);
}
