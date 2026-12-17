// Local process contract tests for case request modify edns.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "case: request modify set edns ecs reaches upstream packet" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 3, 3, 3, 3 } } });
    defer upstream.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}],
        \\  "rules": [
        \\    {{
        \\      "name": "set-ecs",
        \\      "request": [
        \\        {{
        \\          "match": {{ "qname": {{ "full": ["ecs.modify.case.test"] }} }},
        \\          "actions": [
        \\            {{ "modify": {{ "set": {{ "edns": {{ "ecs": "1.2.3.0/24" }} }} }} }},
        \\            {{ "forward": {{ "upstream": "u1" }} }}
        \\          ]
        \\        }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    ,
        .{ listen_port, upstream.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const packet = try fixtures.queryDnsOverUdp(listen_port, "ecs.modify.case.test", 1, 0xEC01, 5000, std.testing.allocator);
    defer std.testing.allocator.free(packet);
    try fixtures.expectSingleAAnswer(packet, "ecs.modify.case.test", "3.3.3.3", 600);

    const upstream_query = try upstream.copyLastQuery(std.testing.allocator);
    defer std.testing.allocator.free(upstream_query);

    const edns_opt = (try fixtures.dns.edns.parseEdnsFromPacket(upstream_query, std.testing.allocator)) orelse return error.TestUnexpectedResult;
    defer edns_opt.deinitView(std.testing.allocator);
    const ecs_rr = fixtures.dns.edns.findEdnsOption(&edns_opt, .CLIENT_SUBNET) orelse return error.TestUnexpectedResult;
    const ecs = try fixtures.dns.edns.EcsOption.parse(ecs_rr.data);

    try std.testing.expectEqual(@as(u16, 1), ecs.family);
    try std.testing.expectEqual(@as(u8, 24), ecs.source_prefix_length);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, ecs.address);
}
