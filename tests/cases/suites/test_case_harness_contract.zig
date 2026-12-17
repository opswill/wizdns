// Verifies process fixtures wait for readiness without duplicating business queries or restarting failures.
const std = @import("std");
const execute = @import("../support/case_execute.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const process = @import("../../support/core/process_runner.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");

const queries = "{\"queries\":[{\"protocol\":\"udp\",\"qname\":\"once.harness.test\"}]}";
const expects = "{\"expect\":[{\"rcode\":0,\"answer_ip\":\"9.9.9.9\"}]}";

fn config(allocator: std.mem.Allocator, listener: []const u8, upstream: u16) ![]u8 {
    return allocator.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
        \\"listeners":[{{"name":"udp","protocol":"udp","address":"127.0.0.1","port":{s}}}],
        \\"upstreams":[{{"server":{{"name":"mock","protocol":"udp","address":"127.0.0.1","port":{d}}}}}]}}
    , .{ listener, upstream });
}

test "case harness: watchdog termination is a timeout and reaps the process" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const cfg = try config(std.testing.allocator, "0", 1);
    defer std.testing.allocator.free(cfg);
    var child = try process.spawnWithConfig(&tmp, "config.json", cfg);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    try std.testing.expectError(error.GracefulShutdownTimeout, process.waitForExit(&child, 1000));
    try std.testing.expect(child.id == null);
}

test "case harness: one listed query produces exactly one upstream request" {
    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 9, 9, 9, 9 }, .delay_ms = 350 } });
    defer upstream.deinit();
    const cfg = try config(std.testing.allocator, "\"__UDP_PORT__\"", upstream.port);
    defer std.testing.allocator.free(cfg);
    try execute.runCase(.{ .name = "single_request", .config_json = cfg, .queries_json = queries, .expect_json = expects });
    try std.testing.expectEqual(@as(u32, 1), upstream.queryCount());
}

test "case harness: occupied listener fails before sending a business query" {
    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 9, 9, 9, 9 } } });
    defer upstream.deinit();
    const listener = try std.testing.allocator.print("{d}", .{upstream.port});
    defer std.testing.allocator.free(listener);
    const cfg = try config(std.testing.allocator, listener, upstream.port);
    defer std.testing.allocator.free(cfg);
    try std.testing.expectError(error.ListenerStartupFailed, execute.runCase(.{ .name = "occupied_listener", .config_json = cfg, .queries_json = queries, .expect_json = expects }));
    try std.testing.expectEqual(@as(u32, 0), upstream.queryCount());
}

test "case harness: an empty query list fails before process creation" {
    try std.testing.expectError(error.InvalidCaseSpec, execute.runCase(.{ .name = "empty", .config_json = "invalid config", .queries_json = "{\"queries\":[]}", .expect_json = "{\"expect\":[]}" }));
}

test "case harness: invalid deadlines rcodes and timeout expectations fail before process creation" {
    for ([_]struct { query: []const u8, expected: []const u8 }{
        .{ .query = "{\"queries\":[{\"qname\":\"case.test\",\"timeout_ms\":0}]}", .expected = "{\"expect\":[{}]}" },
        .{ .query = queries, .expected = "{\"expect\":[{\"rcode\":4096}]}" },
        .{ .query = queries, .expected = "{\"expect\":[{\"timeout\":true,\"answer_ip\":\"1.2.3.4\"}]}" },
    }) |case| try std.testing.expectError(error.InvalidCaseSpec, execute.runCase(.{ .name = "invalid", .config_json = "invalid config", .queries_json = case.query, .expect_json = case.expected }));
}

test "case harness: occupied metrics port fails before any business query" {
    const ports = @import("../../support/core/port_reservation.zig");
    var occupied = try ports.DualProtocolPort.init();
    defer occupied.deinit();
    try fixtures.socket.listen(occupied.tcp.?, 1);
    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 9, 9, 9, 9 } } });
    defer upstream.deinit();
    const cfg = try std.testing.allocator.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"udp","protocol":"udp","address":"127.0.0.1","port":"__UDP_PORT__"}}],
        \\"upstreams":[{{"server":{{"name":"mock","protocol":"udp","address":"127.0.0.1","port":{d}}}}}]}}
    , .{ occupied.port, upstream.port });
    defer std.testing.allocator.free(cfg);
    try std.testing.expectError(error.ListenerStartupFailed, execute.runCase(.{ .name = "occupied_metrics", .config_json = cfg, .queries_json = queries, .expect_json = expects }));
    try std.testing.expectEqual(@as(u32, 0), upstream.queryCount());
}
