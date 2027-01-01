// Local process contract tests for case zone file resource reply.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "case: reply resource serves inline zone_file records" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "resources": [
        \\    {{
        \\      "name": "zone1",
        \\      "type": "inline",
        \\      "format": "zone_file",
        \\      "source": {{ "data": ["$ORIGIN zone.case.test.", "$TTL 70", "www IN A 10.20.30.40", "a\\046b IN A 10.20.30.41", "a.b IN A 10.20.30.42"] }}
        \\    }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "zone-reply",
        \\      "request": [
        \\        {{
        \\          "match": {{ "qname": {{ "resource": ["zone1"] }} }},
        \\          "actions": [{{ "reply": {{ "rcode": "NOERROR", "resource": "zone1" }} }}]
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

    const packet = try fixtures.queryDnsOverUdp(listen_port, "www.zone.case.test", 1, 0xF101, 5000, std.testing.allocator);
    defer std.testing.allocator.free(packet);
    try fixtures.expectSingleAAnswer(packet, "www.zone.case.test", "10.20.30.40", 70);

    for ([_][]const u8{ "a\\.b.zone.case.test", "a.b.zone.case.test" }, [_][]const u8{ "10.20.30.41", "10.20.30.42" }) |name, ip| {
        const answer = try fixtures.queryDnsOverUdp(listen_port, name, 1, 0xF102, 5000, std.testing.allocator);
        defer std.testing.allocator.free(answer);
        try fixtures.expectSingleAAnswer(answer, name, ip, 70);
    }
}
