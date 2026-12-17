// Local process contract tests for case response continue.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "case: response continue with mark re-enters request phase" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var first = fixtures.CountingUdpServer{};
    try first.init(0, .{ .fixed_a = .{ .ip = .{ 1, 1, 1, 1 } } });
    defer first.deinit();

    var second = fixtures.CountingUdpServer{};
    try second.init(0, .{ .fixed_a = .{ .ip = .{ 2, 2, 2, 2 } } });
    defer second.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "first", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }},
        \\    {{ "server": {{ "name": "second", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "first-pass",
        \\      "request": [
        \\        {{ "match": {{ "qname": {{ "full": ["response.continue.case.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "first" }} }}] }}
        \\      ],
        \\      "response": [
        \\        {{ "match": {{ "rcode": ["0"] }}, "actions": [{{ "continue": {{ "mark": "retry" }} }}] }}
        \\      ]
        \\    }},
        \\    {{
        \\      "name": "second-pass",
        \\      "request": [
        \\        {{ "match": {{ "mark": "retry" }}, "actions": [{{ "forward": {{ "upstream": "second" }} }}] }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    ,
        .{ listen_port, first.port, second.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const packet = try fixtures.queryDnsOverUdp(listen_port, "response.continue.case.test", 1, 0xC201, 5000, std.testing.allocator);
    defer std.testing.allocator.free(packet);

    try fixtures.expectSingleAAnswer(packet, "response.continue.case.test", "2.2.2.2", 600);
    try std.testing.expectEqual(@as(u32, 1), first.queryCount());
    try std.testing.expectEqual(@as(u32, 1), second.queryCount());
}
