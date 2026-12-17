// Ensures the public-network harness exposes DNS failures without replaying requests.
const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const process = @import("../../support/core/process_runner.zig");
const network = @import("../../network/support/network_runtime.zig");

test "network harness: a rejected UDP response fails immediately without replay" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    var port: u16 = 0;
    const config = try std.testing.allocator.print(
        \\{{
        \\  "global": {{"log": {{"level": "debug", "output": "dns.log"}}}},
        \\  "listeners": [{{"name": "udp", "protocol": "udp", "address": "127.0.0.1", "port": {d}}}],
        \\  "upstreams": [{{"server": {{"name": "unused", "protocol": "udp", "address": "127.0.0.1", "port": 1}}}}],
        \\  "rules": [{{"name": "reject", "request": [{{"match": {{"qname": {{"full": ["rejected.canary.test"]}}}}, "actions": [{{"reject": {{"rcode": "3"}}}}]}}]}}]
        \\}}
    , .{port});
    defer std.testing.allocator.free(config);
    var child = try process.spawnWithConfig(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    port = try process.listenerPort(&tmp, "dns.log", "udp");
    try std.testing.expectError(error.UnexpectedDnsRcode, network.query(.udp, port, "rejected.canary.test", 0, 0xCA01, 1000));
    try process.stopGracefully(&child);
    const log = try tmp.dir().readFileAlloc(std.testing.io, "dns.log", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(log);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, log, "执行动作: type=reject_rcode"));
}

test "network harness: local errors propagate while DNS failures are candidate results" {
    const matrix = @import("../../network/support/upstream_matrix.zig");
    const fixtures = @import("../../support/scenario_fixtures.zig");
    const invalid: matrix.Candidate = .{ .label = "invalid", .upstream_json = "", .timeout_ms = 1000 };
    try std.testing.expectError(error.InvalidCandidateIndex, matrix.run(invalid, 256));
    for ([_]u4{ 0, 3 }) |rcode| {
        var server: fixtures.CountingUdpServer = .{};
        try server.init(0, .{ .reject = .{ .rcode = rcode } });
        defer server.deinit();
        const upstream = try std.testing.allocator.print(
            \\{{"server":{{"name":"local","protocol":"udp","address":"127.0.0.1","port":{d}}}}}
        , .{server.port});
        defer std.testing.allocator.free(upstream);
        const failure = try matrix.run(.{ .label = "local", .upstream_json = upstream, .timeout_ms = 5000 }, 0);
        if (rcode == 0) {
            try std.testing.expect(failure == null);
            try std.testing.expectEqual(@as(u32, 7), server.queryCount());
        } else {
            try std.testing.expectEqual(error.UnexpectedDnsRcode, failure.?);
            try std.testing.expectEqual(@as(u32, 1), server.queryCount());
        }
    }
}
