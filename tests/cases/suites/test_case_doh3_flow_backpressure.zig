// Real DoH3 listeners retain responses under stream and connection credit through recovery, cancel, reuse and stop.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const clients = @import("../support/dns_client_async_protocols.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const flow = @import("../support/quic_flow_peer.zig");
const wizdns = @import("wizdns");
const q = wizdns.platform.bindings.quic;
const fixtures = @import("../../support/scenario_fixtures.zig");
const answers = @import("../../support/asserts/dns_packet_asserts.zig");

fn runCoalescedFin(workers: usize, comptime force_poll: bool) !void {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
        \\"listeners":[{{"name":"h3","protocol":"doh","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":16,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h3"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["coalesced.fin.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{workers});
    defer a.free(config);
    const spawn = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    var child = try spawn(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = try process.listenerPort(&tmp, "dns.log", "h3");
    const packet = try runtime.buildDnsQuery(a, 7, "coalesced.fin.test", 1);
    defer a.free(packet);
    const streams = try a.alloc(flow.Stream, 8);
    defer a.free(streams);
    @memset(streams, .{});
    var trace: flow.Trace = .{ .fin_streams = streams };
    const peer = try flow.Peer.init(runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port), .h3, true, null, &trace);
    defer peer.deinit();
    for (streams) |*stream| try peer.submit(stream, packet);
    var deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    for (streams) |*stream| {
        while (stream.wire_len < 8) try peer.drive(deadline);
        try std.testing.expectEqual(8, stream.wire_len);
        try std.testing.expect(!stream.fin);
    }
    for (streams) |*stream| try peer.release(stream);
    deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    for (streams) |*stream| {
        while (!stream.fin) try peer.drive(deadline);
        try std.testing.expectEqual(200, stream.status);
        try runtime.dns.response_validation.validateResponseMatchesQuery(stream.bytes[0..stream.len], packet);
        const header = try runtime.dns.parseHeader(stream.bytes[0..stream.len]);
        try std.testing.expectEqual(3, header.rcode);
    }
    try std.testing.expect(trace.failure == null);
    const coalesced = trace.coalesced_fin;
    try process.stopGracefully(&child);
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    try std.testing.expect(coalesced);
}

test "case: H3 coalesces first FIN frames after shared credit release" {
    for ([_]usize{ 1, 4 }) |workers| try runCoalescedFin(workers, false);
}

test "case: poll H3 coalesces first FIN frames after shared credit release" {
    try process_trace.requireSupported();
    for ([_]usize{ 1, 4 }) |workers| try runCoalescedFin(workers, true);
}

fn run(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    const allocator = std.testing.allocator;
    for ([_]bool{ false, true }) |cancel_first| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        var port: u16 = 0;
        const cfg = try allocator.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
            \\"listeners":[{{"name":"h3","protocol":"doh","address":"127.0.0.1","port":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h3"]}}}}],
            \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
            \\"rules":[{{"name":"health","request":[{{"match":{{"qname":{{"full":["drop.owner.test"]}}}},"actions":[{{"reject":{{"drop":true}}}}]}},{{"match":{{"qname":{{"full":["health.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{port});
        defer allocator.free(cfg);
        var child = try spawn(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        port = try process.listenerPort(&tmp, "dns.log", "h3");
        const packet = try runtime.buildDnsQuery(allocator, 0, "health.owner.test", 1);
        defer allocator.free(packet);
        var streams: [3]flow.Stream = @splat(.{});
        const peer = try flow.Peer.init(runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port), .h3, true, null, null);
        defer peer.deinit();
        try peer.submit(&streams[0], packet);
        try peer.submit(&streams[1], packet);
        var deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (streams[0].wire_len < 8 or streams[1].wire_len < 8) try peer.drive(deadline);
        for (streams[0..2]) |stream| {
            try std.testing.expectEqual(@as(usize, 8), stream.wire_len);
            try std.testing.expect(!stream.fin);
        }
        // Bidirectional streams are blocked; HTTP/3 control and QPACK streams keep credit.
        try clients.queryDnsOverDoh3ExpectRcode(port, "health.owner.test", 3, 210);
        if (cancel_first) try peer.cancel(&streams[0]) else try peer.release(&streams[0]);
        try peer.release(&streams[1]);
        deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (!streams[1].fin or (!cancel_first and !streams[0].fin)) try peer.drive(deadline);
        for (streams[0..2], 0..) |stream, i| {
            try std.testing.expect(stream.closes <= 1);
            if (i == 0 and cancel_first) {
                try std.testing.expectEqual(@as(usize, 8), stream.wire_len);
                try std.testing.expect(!stream.fin);
                continue;
            }
            try std.testing.expectEqual(packet.len, stream.len);
            try std.testing.expectEqual(@as(u16, 200), stream.status);
            try std.testing.expectEqualSlices(u8, packet[12..], stream.bytes[12..stream.len]);
            const header = try runtime.dns.parseHeader(stream.bytes[0..stream.len]);
            try runtime.dns.response_validation.validateResponseMatchesQuery(stream.bytes[0..stream.len], packet);
            try std.testing.expectEqual(@as(u16, 0), header.id);
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
        }
        const drop = try runtime.buildDnsQuery(allocator, 0, "drop.owner.test", 1);
        defer allocator.free(drop);
        var dropped: flow.Stream = .{};
        try peer.submit(&dropped, drop);
        deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (dropped.closes == 0) try peer.drive(deadline);
        try std.testing.expectEqual(1, dropped.closes);
        try std.testing.expectEqual(0, dropped.wire_len);

        // A reused connection still gives a new stream only its initial 8-byte credit.
        try peer.submit(&streams[2], packet);
        deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (streams[2].wire_len < 8) try peer.drive(deadline);
        try std.testing.expectEqual(@as(usize, 8), streams[2].wire_len);
        try std.testing.expect(!streams[2].fin);
        try clients.queryDnsOverDoh3ExpectRcode(port, "health.owner.test", 3, 211);
        try process.stopGracefully(&child);
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    }
}

test "case: DoH3 exhausted response credit resumes cancels reuses and stops" {
    try run(false);
}

test "case: poll DoH3 exhausted response credit resumes cancels reuses and stops" {
    try process_trace.requireSupported();
    try run(true);
}

const ConnectionPhase = enum { release, cancel, stop };

fn connectionSnapshot(port: u16) !std.json.Parsed(std.json.Value) {
    var response = try fixtures.httpGet(port, "/stats", 5000, std.testing.allocator);
    defer response.deinit(std.testing.allocator);
    return std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{});
}

fn runConnection(workers: usize, comptime force_poll: bool, phase: ConnectionPhase) !void {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);
    const txt: [255]u8 = @splat('x');
    const entry = try a.print("{{\"name\":\"connection.credit.test\",\"type\":\"TXT\",\"data\":\"{s}\",\"ttl\":60}}", .{txt});
    defer a.free(entry);
    const entries: [160][]const u8 = @splat(entry);
    const records = try std.mem.join(a, ",", &entries);
    defer a.free(records);
    const metrics_port = try process.pickEphemeralTcpPort();
    const config = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"h3","protocol":"doh","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":8,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h3"]}}}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
        \\"rules":[{{"name":"reply","request":[{{"match":{{"qname":{{"full":["connection.credit.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR","answer":[{s}]}}}}]}}]}}]}}
    , .{ metrics_port, workers, records });
    defer a.free(config);
    const spawn = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    var child = try spawn(&tmp, "config.json", config);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "dns.log");
    const port = try process.listenerPort(&tmp, "dns.log", "h3");
    const packet = try runtime.buildDnsQuery(a, 0xC001, "connection.credit.test", 16);
    defer a.free(packet);
    const streams = try a.alloc(flow.Stream, 9);
    defer a.free(streams);
    @memset(streams, .{});
    var trace: flow.Trace = .{};
    const peer = try flow.Peer.init(runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port), .h3, false, null, &trace);
    defer peer.deinit();
    const params = q.c.ngtcp2_conn_get_local_transport_params2(peer.conn.?).*;
    try std.testing.expectEqual(262144, params.initial_max_data);
    try std.testing.expectEqual(65535, params.initial_max_stream_data_bidi_local);
    for (streams[0..8]) |*stream| try peer.submit(stream, packet);
    const blocked_by = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    while (true) {
        var all_acked = true;
        for (streams[0..8]) |stream| {
            all_acked = all_acked and stream.acknowledged_bytes != 0;
        }
        const credit = @max(params.initial_max_data, trace.max_data_sent);
        try std.testing.expect(trace.received_stream_bytes <= credit);
        if (trace.received_stream_bytes == credit and all_acked) break;
        try peer.drive(blocked_by);
    }
    var unfinished: usize = 0;
    for (streams[0..8]) |stream| {
        try std.testing.expect(stream.wire_len < params.initial_max_stream_data_bidi_local);
        if (!stream.fin) unfinished += 1;
    }
    try std.testing.expect(unfinished >= 2);
    var held = try connectionSnapshot(metrics_port);
    defer held.deinit();
    const listener = held.value.object.get("listeners").?.object.get("h3").?.object;
    try std.testing.expectEqual(8, listener.get("requests").?.integer);
    try std.testing.expectEqual(8, listener.get("responses").?.integer);
    try std.testing.expectEqual(0, listener.get("inflight").?.integer);
    const stats = listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(1, stats.get("active_units").?.integer);
    try std.testing.expect(stats.get("quic_stream_used").?.integer >= unfinished);
    if (phase != .stop) {
        if (phase == .cancel) {
            for (streams[0..8]) |*stream| if (!stream.fin) {
                try peer.cancel(stream);
            };
        } else q.c.ngtcp2_conn_extend_max_offset(peer.conn.?, params.initial_max_data);
        const complete_by = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (q.c.ngtcp2_conn_get_streams_bidi_left2(peer.conn.?) < 8) try peer.drive(complete_by);
        var canceled: usize = 0;
        for (streams[0..8]) |stream| {
            try std.testing.expectEqual(1, stream.closes);
            if (stream.fin) {
                try std.testing.expectEqual(200, stream.status);
                try answers.expectTxtAnswers(stream.bytes[0..stream.len], packet, 160, 60, &txt);
            } else {
                try std.testing.expectEqual(.cancel, phase);
                canceled += 1;
            }
        }
        try std.testing.expectEqual(if (phase == .cancel) unfinished else 0, canceled);
        var drained = try connectionSnapshot(metrics_port);
        defer drained.deinit();
        const live = drained.value.object.get("listeners").?.object.get("h3").?.object;
        try std.testing.expectEqual(0, live.get("connections").?.object.get("runtime").?.object.get("quic_stream_used").?.integer);
        if (phase == .cancel) q.c.ngtcp2_conn_extend_max_offset(peer.conn.?, params.initial_max_data);
        try peer.submit(&streams[8], packet);
        const healthy_by = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (!streams[8].fin or streams[8].closes == 0) try peer.drive(healthy_by);
        try std.testing.expectEqual(200, streams[8].status);
        try answers.expectTxtAnswers(streams[8].bytes[0..streams[8].len], packet, 160, 60, &txt);
    }
    var final = try connectionSnapshot(metrics_port);
    defer final.deinit();
    const final_listener = final.value.object.get("listeners").?.object.get("h3").?.object;
    const completed: i64 = if (phase == .stop) 8 else 9;
    try std.testing.expectEqual(completed, final_listener.get("requests").?.integer);
    try std.testing.expectEqual(completed, final_listener.get("responses").?.integer);
    try std.testing.expectEqual(0, final_listener.get("inflight").?.integer);
    const final_stats = final_listener.get("connections").?.object.get("runtime").?.object;
    try std.testing.expectEqual(1, final_stats.get("active_units").?.integer);
    const retained = final_stats.get("quic_stream_used").?.integer;
    if (phase == .stop) try std.testing.expect(retained >= unfinished and retained <= 8) else try std.testing.expect(retained <= 1);
    for ([_][]const u8{ "admission_rejected_connections", "admission_rejected_ingress_queue", "admission_rejected_result_queue", "quic_stream_rejected" }) |key| try std.testing.expectEqual(0, final_stats.get(key).?.integer);
    try std.testing.expectEqual(0, final.value.object.get("upstreams").?.object.get("unused").?.object.get("queries").?.integer);
    try process.stopGracefully(&child);
    if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
}

test "case: H3 connection credit exhausts resumes cancels and stops independently of stream credit" {
    for ([_]usize{ 1, 2, 4 }) |workers| for (std.enums.values(ConnectionPhase)) |phase| try runConnection(workers, false, phase);
}

test "case: poll H3 connection credit exhausts resumes cancels and stops independently of stream credit" {
    try process_trace.requireSupported();
    for ([_]usize{ 1, 2, 4 }) |workers| for (std.enums.values(ConnectionPhase)) |phase| try runConnection(workers, true, phase);
}
