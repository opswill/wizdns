// Local process contract tests for case doh listener http1 keepalive.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_classic = @import("../support/dns_client_classic.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "case: doh listener reuses one http1 keep-alive connection" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var upstream_server: fixtures.CountingUdpServer = .{};
    try upstream_server.init(0, .{ .reject = .{ .rcode = 5 } });
    defer upstream_server.deinit();
    const upstream_port = upstream_server.port;

    var listen_port: u16 = 0;

    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [
        \\    {{
        \\      "name": "case-doh-h1",
        \\      "protocol": "doh",
        \\      "port": {d},
        \\      "address": "127.0.0.1",
        \\      "tls": {{ "cert_file": "server.crt", "key_file": "server.key" }}
        \\    }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}
        \\  ],
        \\  "rules": []
        \\}}
    ,
        .{ listen_port, upstream_port },
    );
    defer std.testing.allocator.free(cfg);

    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    var child = try process_runner.spawnWizdns(tmp.dir(), "config.json");
    defer process_runner.cleanupChild(&child);

    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "case-doh-h1");
    try dns_client_classic.queryDnsOverDohKeepAliveTwiceExpectRcode(
        listen_port,
        "keepalive.first.listener.case.test",
        "keepalive.second.listener.case.test",
        5,
        0xD101,
        0xD102,
    );
    try process_runner.stopGracefully(&child);
}
