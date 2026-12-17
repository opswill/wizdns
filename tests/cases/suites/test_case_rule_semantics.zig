// Local process contract tests for case rule semantics.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_classic = @import("../support/dns_client_classic.zig");
const dns_client_async_protocols = @import("../support/dns_client_async_protocols.zig");
const process_runner = @import("../../support/core/process_runner.zig");

const port_reservation = @import("../../support/core/port_reservation.zig");

const cert_pem = @embedFile("../../fixtures/tls/server.crt");
const key_pem = @embedFile("../../fixtures/tls/server.key");

test "case: server-style mixed listeners coexist on shared ports" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    try tmpdir.writeFile(tmp.dir(), "server.crt", cert_pem);
    try tmpdir.writeFile(tmp.dir(), "server.key", key_pem);

    var reservations = try port_reservation.reserve(3);
    defer for (&reservations) |*port| port.deinit();
    const plain_port = reservations[0].port;
    const tls_port = reservations[1].port;
    const quic_https_port = reservations[2].port;
    const qname = "multi.listener.case.test";

    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [
        \\    {{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }},
        \\    {{ "name": "tcp-main", "protocol": "tcp", "address": "127.0.0.1", "port": {d} }},
        \\    {{ "name": "tls-main", "protocol": "dot", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "server.crt", "key_file": "server.key", "min_version": "1.2" }} }},
        \\    {{ "name": "doh-main", "protocol": "doh", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "server.crt", "key_file": "server.key", "min_version": "1.2", "alpn_protocols": ["h2"] }} }},
        \\    {{ "name": "doh3-main", "protocol": "doh", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "server.crt", "key_file": "server.key", "min_version": "1.3", "alpn_protocols": ["h3"] }} }},
        \\    {{ "name": "doq-main", "protocol": "doq", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "server.crt", "key_file": "server.key", "min_version": "1.3" }} }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "reject-all",
        \\      "request": [
        \\        {{
        \\          "match": {{ "qname": {{ "full": ["{s}"] }} }},
        \\          "actions": [ {{ "reject": {{ "rcode": "3" }} }} ]
        \\        }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    ,
        .{ plain_port, plain_port, tls_port, quic_https_port, quic_https_port, tls_port, qname },
    );
    defer std.testing.allocator.free(cfg);

    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    for (&reservations) |*port| port.deinit();
    var child = try process_runner.spawnWizdns(tmp.dir(), "config.json");
    defer process_runner.cleanupChild(&child);

    try process_runner.waitForStartup(&tmp, "dns.log");
    try dns_client_classic.queryDnsOverUdpExpectRcode(plain_port, qname, 3, 0xA101);
    try dns_client_classic.queryDnsOverTcpExpectRcode(plain_port, qname, 3, 0xA102);
    try dns_client_classic.queryDnsOverDotExpectRcode(tls_port, qname, 3, 0xA103);
    try dns_client_async_protocols.queryDnsOverDohH2ExpectRcode(quic_https_port, qname, 3, 0xA104);
    try dns_client_async_protocols.queryDnsOverDoh3ExpectRcode(quic_https_port, qname, 3, 0xA105);
    try dns_client_async_protocols.queryDnsOverDoqExpectRcode(tls_port, qname, 3, 0xA106);
    try process_runner.stopGracefully(&child);
}
