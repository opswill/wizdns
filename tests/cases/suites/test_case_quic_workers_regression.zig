// Real QUIC connections keep their owner across CID activity and use every configured worker.
const std = @import("std");
const process = @import("../../support/core/process_runner.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const trace = @import("../../support/platform/process_trace.zig");

fn run(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    const a = std.testing.allocator;
    for ([_][]const u8{ "doq", "doh" }) |protocol| {
        const Case = struct { workers: usize, capacity: usize, connections: usize };
        for ([_]Case{ .{ .workers = 1, .capacity = 32, .connections = 2 }, .{ .workers = 4, .capacity = 32, .connections = 8 }, .{ .workers = 8, .capacity = 1, .connections = 1 } }) |case| {
            const workers = case.workers;
            var tmp = tmpdir.Tmp.init();
            defer tmp.deinit();
            try tls.writeDefaultTlsFixtures(&tmp);
            const cfg = try a.print(
                \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
                \\"listeners":[{{"name":"quic","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["{s}"]}}}}],
                \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
                \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["first.owner.test","second.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
            , .{ protocol, workers, case.capacity, if (std.mem.eql(u8, protocol, "doq")) "doq" else "h3" });
            defer a.free(cfg);
            var child = try spawn(&tmp, "config.json", cfg);
            defer process.cleanupChild(&child);
            try process.waitForStartup(&tmp, "dns.log");
            const port = try process.listenerPort(&tmp, "dns.log", "quic");
            for (0..case.connections) |i| {
                const query: *const fn (u16, []const u8, []const u8, u4, u16, u16) anyerror!void = if (std.mem.eql(u8, protocol, "doq")) clients.queryDnsOverDoqTwiceExpectRcode else clients.queryDnsOverDoh3TwiceExpectRcode;
                try query(port, "first.owner.test", "second.owner.test", 3, @intCast(i * 2), @intCast(i * 2 + 1));
            }
            try process.stopGracefully(&child);
            const log = try tmp.dir().readFileAlloc(std.testing.io, "dns.log", a, .limited(1024 * 1024));
            defer a.free(log);
            const topology = try a.print("connection_owners={d} socket_owners=1 threads={d}", .{ workers, if (workers == 1) @as(usize, 1) else workers + 1 });
            defer a.free(topology);
            try std.testing.expect(std.mem.find(u8, log, topology) != null);
            for (0..workers) |id| {
                const accepted = if (id < case.connections) (case.connections + workers - 1 - id) / workers else 0;
                const owner = try a.print("QUIC owner statistics: owner={d} accepted={d} requests={d}", .{ id, accepted, accepted * 2 });
                defer a.free(owner);
                try std.testing.expect(std.mem.find(u8, log, owner) != null);
            }
            if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
        }
    }
}
test "case: QUIC connections retain ownership and use W workers" {
    try run(false);
}
test "case: poll QUIC connections retain ownership and use W workers" {
    try trace.requireSupported();
    try run(true);
}

fn capacity(force_poll: bool) !void {
    const fixtures = @import("../../support/scenario_fixtures.zig");
    const flow = @import("../support/quic_flow_peer.zig");
    const runtime = @import("../support/dns_client_runtime.zig");
    const a = std.testing.allocator;
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    var upstream: fixtures.CountingUdpServer = .{};
    try upstream.init(0, .no_response);
    defer upstream.deinit();
    for ([_]bool{ false, true }) |http3| {
        const Case = struct { workers: usize, queries: usize };
        for ([_]Case{ .{ .workers = 1, .queries = 16 }, .{ .workers = 8, .queries = 32 }, .{ .workers = 8, .queries = 1 } }) |case| {
            var tmp = tmpdir.Tmp.init();
            defer tmp.deinit();
            try tls.writeDefaultTlsFixtures(&tmp);
            const metrics_port = try process.pickEphemeralTcpPort();
            const cfg = try a.print(
                \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
                \\"listeners":[{{"name":"quic","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["{s}"]}}}}],
                \\"upstreams":[{{"server":{{"name":"pending","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":64,"timeout":60000}}}}]}}
            , .{ metrics_port, if (http3) "doh" else "doq", case.workers, case.queries, if (http3) "h3" else "doq", upstream.port });
            defer a.free(cfg);
            var child = try spawn(&tmp, "config.json", cfg);
            defer process.cleanupChild(&child);
            try process.waitForStartup(&tmp, "dns.log");
            const port = try process.listenerPort(&tmp, "dns.log", "quic");
            const query = try runtime.buildDnsQuery(a, 0, "pending.owner.test", 1);
            defer a.free(query);
            const framed = try a.alloc(u8, query.len + 2);
            defer a.free(framed);
            std.mem.writeInt(u16, framed[0..2], @intCast(query.len), .big);
            @memcpy(framed[2..], query);
            const streams = try a.alloc(flow.Stream, case.queries);
            defer a.free(streams);
            @memset(streams, .{});
            const peer = try flow.Peer.init(runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port), if (http3) .h3 else .doq, false, null, null);
            defer peer.deinit();
            const baseline = upstream.queryCount();
            for (streams) |*stream| try peer.submit(stream, if (http3) query else framed);
            const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
            while (upstream.queryCount() < baseline + case.queries) try peer.drive(deadline);
            var response = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
            defer response.deinit(a);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, response.body, .{});
            defer parsed.deinit();
            const snapshot = parsed.value.object.get("listeners").?.object.get("quic").?.object.get("connections").?.object.get("runtime").?.object;
            try std.testing.expectEqual(@as(i64, @intCast(case.queries)), snapshot.get("inflight_jobs").?.integer);
            try std.testing.expectEqual(@as(i64, @intCast(case.queries)), snapshot.get("quic_stream_used").?.integer);
            try std.testing.expectEqual(@as(i64, @intCast(case.queries * 2)), snapshot.get("quic_stream_capacity").?.integer);
            const native_limit = try @import("wizdns").internals.transport.quic.runtime.nativeMemoryBytes(case.queries * 2);
            try std.testing.expectEqual(@as(i64, @intCast(native_limit)), snapshot.get("quic_native_capacity_bytes").?.integer);
            try std.testing.expect(snapshot.get("quic_native_used_bytes").?.integer > 0);
            try std.testing.expect(snapshot.get("quic_native_used_bytes").?.integer <= @as(i64, @intCast(native_limit)));
            try std.testing.expectEqual(0, snapshot.get("quic_native_rejected").?.integer);
            try std.testing.expectEqual(@as(i64, @intCast(case.queries * 2)), snapshot.get("result_queue_max_len").?.integer);
            try std.testing.expectEqual(@as(i64, 1), snapshot.get("active_units").?.integer);
            try process.stopGracefully(&child);
            if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
        }
    }
}

test "case: one QUIC connection owns all Q slots with idle siblings and stops pending queries" {
    try capacity(false);
}
test "case: poll one QUIC connection owns all Q slots with idle siblings and stops pending queries" {
    try trace.requireSupported();
    try capacity(true);
}
