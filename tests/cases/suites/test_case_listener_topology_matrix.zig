// Actual process thread counts verify W and enabled listener pools independently of plan values.
const std = @import("std");
const wizdns = @import("wizdns");
const process = @import("../../support/core/process_runner.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const tls = @import("../../support/tls/fixtures.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const skip = @import("../../support/core/skip.zig");

const Topology = struct {
    protocol: []const u8,
    alpn: ?[]const u8 = null,
    stream: bool = false,
    datagram: bool = false,

    fn owners(self: Topology, workers: usize) usize {
        const stream: usize = if (self.stream) workers else 0;
        const datagram = if (!self.datagram)
            0
        else if (workers == 1)
            @as(usize, 1)
        else if (std.mem.eql(u8, self.protocol, "udp") and wizdns.platform.compat.socket.supportsUdpReusePortLoadBalance())
            workers
        else
            workers + 1;
        return stream + datagram;
    }
};

fn measure(topology: Topology, workers: ?usize, expected_owners: usize) !usize {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls.writeDefaultTlsFixtures(&tmp);
    const metrics_port = try process.pickEphemeralTcpPort();
    const tls_json = if (topology.alpn) |alpn|
        try a.print(",\"tls\":{{\"cert_file\":\"server.crt\",\"key_file\":\"server.key\",\"alpn_protocols\":{s}}}", .{alpn})
    else
        try a.dupe(u8, "");
    defer a.free(tls_json);
    const workers_json = if (workers) |w|
        try a.print(",\"worker_count\":{d}", .{w})
    else
        try a.dupe(u8, "");
    defer a.free(workers_json);
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"topology","protocol":"{s}","address":"127.0.0.1","port":0{s},"query_concurrency":8{s}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9,"query_concurrency":1}}}}]}}
    , .{ metrics_port, topology.protocol, workers_json, tls_json });
    defer a.free(config);
    var child = try process.spawnWithConfig(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    var response = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
    defer response.deinit(a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, response.body, .{});
    defer parsed.deinit();
    const count: usize = @intCast(parsed.value.object.get("server").?.object.get("threads").?.integer);
    try std.testing.expect(count > 0);
    const listener = parsed.value.object.get("listeners").?.object.get("topology").?.object;
    const runtime = listener.get("connections").?.object.get("runtime").?.object;
    if (std.mem.eql(u8, topology.protocol, "udp")) {
        const sockets = if (wizdns.platform.compat.socket.supportsUdpReusePortLoadBalance()) expected_owners else 1;
        const result_slots = 8 + 8 + sockets * wizdns.platform.compat.net.max_mmsg_batch;
        try std.testing.expectEqual(@as(i64, @intCast(result_slots)), runtime.get("result_queue_max_len").?.integer);
    }
    const wait = runtime.get("wait").?.object;
    const instances = wait.get("backend_instances").?.object;
    try std.testing.expectEqual(0, instances.get("unknown").?.integer);
    var owners: i64 = 0;
    for (instances.values()) |value| owners += value.integer;
    try std.testing.expectEqual(@as(i64, @intCast(expected_owners)), owners);
    try process.stopGracefully(&child);
    return count;
}

fn expectThreadTopology(expected_total: usize, min_threads: usize, actual: usize) !void {
    const slack = @import("../../support/platform/process_probe.zig").thread_count_os_slack;
    if (slack == 0) {
        try std.testing.expectEqual(expected_total, actual);
        return;
    }
    try std.testing.expect(actual >= min_threads);
    const diff = if (actual >= expected_total) actual - expected_total else expected_total - actual;
    if (diff > slack) {
        std.debug.print("expected {d} (+/- {d}), found {d}\n", .{ expected_total, slack, actual });
        return error.TestExpectedEqual;
    }
}

test "case: actual W=1 2 4 8 thread topology matches every listener and enabled ALPN pool" {
    if (!@import("../../support/platform/process_probe.zig").has_metrics) return skip.withReason("process thread metrics require Linux, macOS or Windows");
    const baseline = try measure(.{ .protocol = "udp", .datagram = true }, 1, 1);
    const common = baseline - 1;
    const topologies = [_]Topology{
        .{ .protocol = "udp", .datagram = true },
        .{ .protocol = "tcp", .stream = true },
        .{ .protocol = "dot", .alpn = "[\"dot\"]", .stream = true },
        .{ .protocol = "doh", .alpn = "[\"http/1.1\"]", .stream = true },
        .{ .protocol = "doh", .alpn = "[\"h2\"]", .stream = true },
        .{ .protocol = "doh", .alpn = "[\"h2\",\"http/1.1\"]", .stream = true },
        .{ .protocol = "doh", .alpn = "[\"h3\"]", .datagram = true },
        .{ .protocol = "doq", .alpn = "[\"doq\"]", .datagram = true },
        .{ .protocol = "doh", .alpn = "[\"h3\",\"h2\",\"http/1.1\"]", .stream = true, .datagram = true },
    };
    for (topologies) |topology| for ([_]usize{ 1, 2, 4, 8 }) |workers| {
        const expected = topology.owners(workers);
        const actual = try measure(topology, workers, expected);
        const acceptor: usize = @intFromBool(topology.stream);
        try expectThreadTopology(common + expected + acceptor, expected + acceptor, actual);
    };

    // Omitted worker_count uses per-protocol defaults (mixed DoH: unified stream W=4, H3 W=2).
    const mixed_doh: Topology = .{ .protocol = "doh", .alpn = "[\"h3\",\"h2\",\"http/1.1\"]", .stream = true, .datagram = true };
    const default_mixed_owners: usize = 4 + (2 + 1);
    const actual_default_mixed = try measure(mixed_doh, null, default_mixed_owners);
    try expectThreadTopology(common + default_mixed_owners + 1, default_mixed_owners + 1, actual_default_mixed);
}
