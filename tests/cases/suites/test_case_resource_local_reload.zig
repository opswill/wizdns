// Local process contract tests for case resource local reload.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const waitForAnswerIp = @import("../support/resource_observation.zig").waitForAnswerIp;
const dns_client_classic = @import("../support/dns_client_classic.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "case: local hosts resource auto_reload updates reply result" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    try tmpdir.writeFile(tmp.dir(), "hosts.txt", "1.2.3.4 reload.local\n");

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [
        \\    {{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}
        \\  ],
        \\  "resources": [
        \\    {{
        \\      "name": "local_hosts",
        \\      "type": "local",
        \\      "format": "hosts",
        \\      "source": {{ "path": "hosts.txt", "auto_reload": true, "watch_interval": "1s" }}
        \\    }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "reply-from-local-hosts",
        \\      "request": [
        \\        {{
        \\          "match": {{ "qname": {{ "resource": ["local_hosts"] }} }},
        \\          "actions": [ {{ "reply": {{ "rcode": "NOERROR", "resource": "local_hosts" }} }} ]
        \\        }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    ,
        .{listen_port},
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const first = try fixtures.queryDnsOverUdp(listen_port, "reload.local", 1, 0xE101, 2000, std.testing.allocator);
    defer std.testing.allocator.free(first);
    try fixtures.expectSingleAAnswer(first, "reload.local", "1.2.3.4", 600);

    try @import("../support/resource_observation.zig").replaceLocalFile(&tmp, "hosts.txt", "5.6.7.8 reload.local\n");

    try waitForAnswerIp(listen_port, "reload.local", "5.6.7.8", 8000);
    try process_runner.stopGracefully(&child);
}

test "case: local domain_list and addr_list resources participate in request match" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    try tmpdir.writeFile(tmp.dir(), "blocked_domains.txt", "blocked.domain.test\n/^regex\\.domain\\.test$/\n");
    try tmpdir.writeFile(tmp.dir(), "loopback_addrs.txt", "127.0.0.0/8\n");

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "resources": [
        \\    {{ "name": "blocked_domains", "type": "local", "format": "domain_list", "source": {{ "path": "blocked_domains.txt" }} }},
        \\    {{ "name": "loopback_addrs", "type": "local", "format": "addr_list", "source": {{ "path": "loopback_addrs.txt" }} }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "regex-rule",
        \\      "request": [{{
        \\        "match": {{ "qname": {{ "regex": ["^regex[.]rule[.]test$"] }} }},
        \\        "actions": [{{ "reject": {{ "rcode": "REFUSED" }} }}]
        \\      }}]
        \\    }},
        \\    {{
        \\      "name": "addr-resource",
        \\      "request": [{{
        \\        "match": {{ "and": [{{ "source_addr": {{ "resource": ["loopback_addrs"] }} }}, {{ "qname": {{ "full": ["client.hit.test"] }} }}] }},
        \\        "actions": [{{ "reject": {{ "rcode": "REFUSED" }} }}]
        \\      }}]
        \\    }},
        \\    {{
        \\      "name": "domain-resource",
        \\      "request": [{{
        \\        "match": {{ "qname": {{ "resource": ["blocked_domains"] }} }},
        \\        "actions": [{{ "reject": {{ "rcode": "NXDOMAIN" }} }}]
        \\      }}]
        \\    }}
        \\  ]
        \\}}
    ,
        .{listen_port},
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "client.hit.test", 5, 0xE103);
    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "blocked.domain.test", 3, 0xE104);
    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "regex.domain.test", 3, 0xE105);
    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "regex.rule.test", 5, 0xE106);
    try process_runner.stopGracefully(&child);
}
