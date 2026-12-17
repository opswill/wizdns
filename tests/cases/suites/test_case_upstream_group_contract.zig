// Local process contract tests for case upstream group contract.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "case: upstream group failover is wired through config and rules" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var failed = fixtures.CountingUdpServer{};
    try failed.init(0, .no_response);
    defer failed.deinit();

    var healthy = fixtures.CountingUdpServer{};
    try healthy.init(0, .{ .fixed_a = .{ .ip = .{ 4, 5, 6, 7 } } });
    defer healthy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "fail", "address": "127.0.0.1", "protocol": "udp", "port": {d}, "timeout": 250 }} }},
        \\    {{ "server": {{ "name": "ok", "address": "127.0.0.1", "protocol": "udp", "port": {d}, "timeout": 1000 }} }},
        \\    {{ "group": {{ "name": "g1", "members": ["fail", "ok"], "strategy": "failover" }} }}
        \\  ],
        \\  "rules": [{{ "name": "group-forward", "request": [{{ "match": {{ "qname": {{ "full": ["group.case.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "g1" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, failed.port, healthy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const packet = try fixtures.queryDnsOverUdp(listen_port, "group.case.test", 1, 0xD501, 5000, std.testing.allocator);
    defer std.testing.allocator.free(packet);

    try fixtures.expectSingleAAnswer(packet, "group.case.test", "4.5.6.7", 600);
    try std.testing.expectEqual(@as(u32, 1), failed.queryCount());
    try std.testing.expectEqual(@as(u32, 1), healthy.queryCount());
}
