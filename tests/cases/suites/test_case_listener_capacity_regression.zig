// Real listeners share Q across owners and recover capacity after fully occupied query waves.
const std = @import("std");
const h2 = @import("wizdns").platform.bindings.http2;
const process = @import("../../support/core/process_runner.zig");
const ports = @import("../../support/core/port_reservation.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const Connection = @import("../support/tls_connection.zig").Connection;
const flow = @import("../support/h2_flow_client.zig");
const Observed = flow.Observations(512);
const Pending = struct { packet: []u8, peer: runtime.dns_resolve.Address };

fn receivePending(fd: runtime.socket.socket_t) !Pending {
    const a = std.testing.allocator;
    var packet: [runtime.dns.framing.MAX_PAYLOAD_BYTES]u8 = undefined;
    var peer: runtime.dns_resolve.Address = .{ .storage = std.mem.zeroes(runtime.socket.sockaddr_storage), .len = @sizeOf(runtime.socket.sockaddr_storage) };
    const len = try runtime.net.recvfrom(fd, &packet, 0, peer.sockaddrMut(), &peer.len);
    const query = try runtime.buildDnsQuery(a, 0, "pending.capacity.test", 1);
    defer a.free(query);
    var expected = try runtime.dns.response_validation.queryExpectation(query);
    const actual = try runtime.dns.response_validation.queryExpectation(packet[0..len]);
    expected.id = actual.id;
    try std.testing.expectEqualDeep(expected, actual);
    return .{ .packet = try a.dupe(u8, packet[0..len]), .peer = peer };
}

test "case: listener Q is available to one H2 owner with W greater than Q" {
    const a = std.testing.allocator;
    const Case = struct { workers: usize, capacity: usize };
    for ([_]Case{ .{ .workers = 1, .capacity = 32 }, .{ .workers = 8, .capacity = 32 }, .{ .workers = 8, .capacity = 1 }, .{ .workers = 8, .capacity = 3 }, .{ .workers = 8, .capacity = 512 } }) |case| {
        const upstream = try runtime.socket.socket(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
        defer runtime.socket.close(upstream);
        try ports.configureReservation(upstream);
        try runtime.socket.setRecvTimeoutMs(upstream, 5000);
        var address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try runtime.socket.bind(upstream, address.sockaddrConst(), address.getOsSockLen());
        try runtime.socket.getsockname(upstream, address.sockaddrMut(), &address.len);
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        const metrics_port = try process.pickEphemeralTcpPort();
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
            \\"listeners":[{{"name":"doh","protocol":"doh","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":{d},"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2"]}}}}],
            \\"upstreams":[{{"server":{{"name":"pending","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":{d},"timeout":60000}}}}]}}
        , .{ metrics_port, case.workers, case.capacity, address.getPort(), case.capacity });
        defer a.free(cfg);
        var child = try process.spawnWithConfig(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        const port = try process.listenerPort(&tmp, "dns.log", "doh");
        var conn = try Connection.init(port, "h2");
        defer conn.deinit();
        const observed = try a.create(Observed);
        observed.* = .{};
        defer a.destroy(observed);
        var callbacks: ?*h2.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
        defer h2.nghttp2_session_callbacks_del(callbacks);
        h2.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, Observed.frame);
        h2.nghttp2_session_callbacks_set_on_header_callback(callbacks, Observed.header);
        h2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, Observed.data);
        h2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, Observed.close);
        var session: ?*h2.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&session, callbacks, observed, null));
        defer h2.nghttp2_session_del(session);
        try flow.window(session, 65535);
        const ping: [8]u8 = @splat(0);
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_ping(session, 0, &ping));
        try flow.flush(&conn, session);
        const handshake_deadline = runtime.net.makeDeadlineNs(5000).?;
        // Consume server SETTINGS before testing Q above nghttp2's initial stream limit.
        while (observed.ping_acks == 0) try flow.read(&conn, session, handshake_deadline);
        observed.ping_acks = 0;
        var pending: [512]Pending = undefined;
        var retained: usize = 0;
        defer for (pending[0..retained]) |query| a.free(query.packet);
        for (0..case.capacity) |i| {
            try flow.request(&conn, session, @intCast(i + 1), @intCast(2 * i + 1), "pending.capacity.test", 1);
            // Receiving each upstream datagram proves submission and avoids a queued UDP burst.
            pending[retained] = try receivePending(upstream);
            retained += 1;
        }
        // PING follows all request HEADERS on this connection; its ACK is the processing barrier.
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_ping(session, 0, &ping));
        try flow.flush(&conn, session);
        const deadline = runtime.net.makeDeadlineNs(5000).?;
        while (observed.ping_acks == 0) try flow.read(&conn, session, deadline);
        for (observed.statuses[0..case.capacity]) |status| try std.testing.expectEqual(@as(u16, 0), status);
        var stats = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
        defer stats.deinit(a);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, stats.body, .{});
        defer parsed.deinit();
        const listener = parsed.value.object.get("listeners").?.object.get("doh").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(case.capacity)), listener.get("requests").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(case.capacity)), listener.get("inflight").?.integer);
        try std.testing.expectEqual(0, listener.get("responses").?.integer);
        const server = parsed.value.object.get("upstreams").?.object.get("pending").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(case.capacity)), server.get("inflight").?.integer);
        try std.testing.expectEqual(0, server.get("budget_rejected_total").?.integer);
        const snapshot = listener.get("connections").?.object.get("runtime").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(case.capacity)), snapshot.get("admission_hard_active_units").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(case.capacity)), snapshot.get("inflight_jobs").?.integer);
        try std.testing.expectEqual(0, snapshot.get("admission_rejected_ingress_queue").?.integer);
        try std.testing.expectEqual(0, snapshot.get("admission_rejected_result_queue").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(2 * case.capacity)), snapshot.get("h2_stream_capacity").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(case.capacity)), snapshot.get("h2_stream_used").?.integer);
        try std.testing.expectEqual(@as(i64, 0), snapshot.get("h2_stream_rejected").?.integer);
        var prom = try fixtures.httpGet(metrics_port, "/metrics", 5000, a);
        defer prom.deinit(a);
        const expected = try a.print("wizdns_listener_runtime_h2_stream_used{{listener=\"doh\",protocol=\"doh\"}} {d}", .{case.capacity});
        defer a.free(expected);
        try std.testing.expect(std.mem.find(u8, prom.body, expected) != null);
        if (case.capacity > 1) {
            // A second connection avoids the first connection's negotiated Q-stream peer limit.
            var probe = try Connection.init(port, "h2");
            defer probe.deinit();
            const rejected = try a.create(Observed);
            rejected.* = .{};
            defer a.destroy(rejected);
            var probe_session: ?*h2.nghttp2_session = null;
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&probe_session, callbacks, rejected, null));
            defer h2.nghttp2_session_del(probe_session);
            try flow.window(probe_session, 65535);
            try flow.request(&probe, probe_session, 100, 1, "pending.capacity.test", 1);
            const probe_deadline = runtime.net.makeDeadlineNs(5000).?;
            while (rejected.closes[0] == 0) try flow.read(&probe, probe_session, probe_deadline);
            try std.testing.expectEqual(@as(u16, 503), rejected.statuses[0]);
            try std.testing.expectEqual(1, rejected.closes[0]);
            try std.testing.expectEqual(0, rejected.codes[0]);
        }
        if (case.capacity == 512) {
            for (pending[0..retained]) |query| {
                const response = try runtime.dns.buildHostsResponseWithOptions(query.packet, &.{"192.0.2.1"}, 1, .{}, 60, a);
                defer a.free(response);
                try std.testing.expectEqual(response.len, try runtime.net.sendto(upstream, response, 0, query.peer.sockaddrConst(), query.peer.len));
            }
            const response_deadline = runtime.net.makeDeadlineNs(5000).?;
            while (std.mem.findScalar(usize, &observed.closes, 0) != null) try flow.read(&conn, session, response_deadline);
            for (0..case.capacity) |i| {
                try std.testing.expectEqual(1, observed.closes[i]);
                try std.testing.expectEqual(0, observed.codes[i]);
                try std.testing.expectEqual(200, observed.statuses[i]);
                const query = try runtime.buildDnsQuery(a, @intCast(i + 1), "pending.capacity.test", 1);
                defer a.free(query);
                try std.testing.expectEqual(0, try runtime.dns.response_validation.validateResponseMatchesExpectation(observed.bodies[i][0..observed.lengths[i]], try runtime.dns.response_validation.queryExpectation(query)));
                try fixtures.expectSingleAAnswer(observed.bodies[i][0..observed.lengths[i]], "pending.capacity.test", "192.0.2.1", 60);
            }
            var idle = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
            defer idle.deinit(a);
            var idle_stats = try std.json.parseFromSlice(std.json.Value, a, idle.body, .{});
            defer idle_stats.deinit();
            const idle_listener = idle_stats.value.object.get("listeners").?.object.get("doh").?.object;
            try std.testing.expectEqual(0, idle_listener.get("inflight").?.integer);
            try std.testing.expectEqual(512, idle_listener.get("responses").?.integer);
            try std.testing.expectEqual(0, idle_listener.get("connections").?.object.get("runtime").?.object.get("h2_stream_used").?.integer);
            try std.testing.expectEqual(0, idle_stats.value.object.get("upstreams").?.object.get("pending").?.object.get("inflight").?.integer);
            observed.* = .{ .first_stream_id = 1025 };
            for (0..case.capacity) |i| {
                try flow.request(&conn, session, @intCast(i + 1), @intCast(1025 + 2 * i), "pending.capacity.test", 1);
                const query = try receivePending(upstream);
                a.free(query.packet);
            }
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_ping(session, 0, &ping));
            try flow.flush(&conn, session);
            const refill_deadline = runtime.net.makeDeadlineNs(5000).?;
            while (observed.ping_acks == 0) try flow.read(&conn, session, refill_deadline);
            for (observed.statuses) |status| try std.testing.expectEqual(0, status);
            var refilled = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
            defer refilled.deinit(a);
            var refilled_stats = try std.json.parseFromSlice(std.json.Value, a, refilled.body, .{});
            defer refilled_stats.deinit();
            const refilled_listener = refilled_stats.value.object.get("listeners").?.object.get("doh").?.object;
            try std.testing.expectEqual(1024, refilled_listener.get("requests").?.integer);
            try std.testing.expectEqual(512, refilled_listener.get("responses").?.integer);
            try std.testing.expectEqual(512, refilled_listener.get("inflight").?.integer);
            try std.testing.expectEqual(512, refilled_listener.get("connections").?.object.get("runtime").?.object.get("h2_stream_used").?.integer);
            try std.testing.expectEqual(512, refilled_stats.value.object.get("upstreams").?.object.get("pending").?.object.get("inflight").?.integer);
        }
        try process.stopGracefully(&child);
        const log = try tmp.dir().readFileAlloc(std.testing.io, "dns.log", a, .limited(1024 * 1024));
        defer a.free(log);
        const topology = try a.print("router_pollers={d} h1_pollers=0 h2_pollers={d}", .{ @min(case.workers, @as(usize, 2)), case.workers });
        defer a.free(topology);
        try std.testing.expect(std.mem.find(u8, log, topology) != null);
    }
}

fn fullWaves(force_poll: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
    const matrix = @import("../../support/listener_matrix.zig");
    const async_query = @import("../../support/dns/async_query.zig");
    const Protocol = @FieldType(runtime.client_mod.protocol.ProtocolConfig, "protocol");
    const Worker = struct {
        driver: runtime.client_mod.async_driver.AsyncDriver,
        packet: []u8,
        start: *std.Io.Event,
        token: u64 = 0,
        response: ?[]const u8 = null,
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            self.response = async_query.query(self.driver, self.packet, std.testing.allocator, 5000, self.token, "SATURATE".*) catch |err| {
                self.failure = err;
                return;
            };
        }
    };
    const a = std.testing.allocator;
    for ([_]usize{ 1, 2, 4 }) |workers| for (matrix.cases) |spec| {
        const upstream = try runtime.socket.socket(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
        defer runtime.socket.close(upstream);
        try ports.configureReservation(upstream);
        try runtime.socket.setRecvTimeoutMs(upstream, 5000);
        var address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try runtime.socket.bind(upstream, address.sockaddrConst(), address.getOsSockLen());
        try runtime.socket.getsockname(upstream, address.sockaddrMut(), &address.len);
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls_fixtures.writeDefaultTlsFixtures(&tmp);
        const metrics_port = try process.pickEphemeralTcpPort();
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
            \\"listeners":[{{"name":"pressure","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":3{s}}}],
            \\"upstreams":[{{"server":{{"name":"held","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":3,"timeout":60000}}}}]}}
        , .{ metrics_port, spec.protocol, workers, spec.tls_json, address.getPort() });
        defer a.free(cfg);
        var child = try spawn(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        const port = try process.listenerPort(&tmp, "dns.log", "pressure");
        var start: std.Io.Event = .unset;
        var clients: [3]Worker = undefined;
        var prepared: usize = 0;
        defer for (clients[0..prepared]) |client| {
            if (client.response) |response| a.free(response);
            client.driver.deinit();
            a.free(client.packet);
        };
        for (&clients, 0..) |*client, i| {
            const packet = try runtime.buildDnsQuery(a, @intCast(100 + i), "pending.capacity.test", 1);
            errdefer a.free(packet);
            const driver = try runtime.client_factory.createAsyncDriver(std.testing.io, a, .{
                .protocol = switch (spec.client) {
                    inline else => |value| @field(Protocol, @tagName(value)),
                },
                .request_capacity = 2,
                .address = "127.0.0.1",
                .port = port,
                .tls_config = .{ .insecure_skip_verify = true },
                .timeout_ms = 5000,
            });
            client.* = .{ .driver = driver, .packet = packet, .start = &start };
            prepared += 1;
        }
        for (0..2) |wave| {
            start.reset();
            var threads: [3]std.Thread = undefined;
            var started: usize = 0;
            defer {
                start.set(std.testing.io);
                for (threads[0..started]) |thread| thread.join();
            }
            for (&clients, &threads, 0..) |*client, *thread, i| {
                client.token = wave * clients.len + i + 1;
                thread.* = try std.Thread.spawn(.{}, Worker.run, .{client});
                started += 1;
            }
            start.set(std.testing.io);
            var pending: [3]Pending = undefined;
            var retained: usize = 0;
            defer for (pending[0..retained]) |query| a.free(query.packet);
            for (&pending) |*query| {
                query.* = try receivePending(upstream);
                retained += 1;
            }
            var busy = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
            defer busy.deinit(a);
            var busy_stats = try std.json.parseFromSlice(std.json.Value, a, busy.body, .{});
            defer busy_stats.deinit();
            const busy_listener = busy_stats.value.object.get("listeners").?.object.get("pressure").?.object;
            const busy_runtime = busy_listener.get("connections").?.object.get("runtime").?.object;
            try std.testing.expectEqual(3, busy_listener.get("inflight").?.integer);
            try std.testing.expectEqual(3, busy_runtime.get("admission_hard_active_units").?.integer);
            try std.testing.expectEqual(3, busy_runtime.get("inflight_jobs").?.integer);
            try std.testing.expectEqual(0, busy_runtime.get("admission_rejected_ingress_queue").?.integer);
            try std.testing.expectEqual(0, busy_runtime.get("admission_rejected_result_queue").?.integer);
            try std.testing.expectEqual(0, busy_runtime.get("admission_rejected_connections").?.integer);
            if (spec.client != .udp) try std.testing.expectEqual(3, busy_runtime.get("active_units").?.integer);
            if (spec.client == .doh2) {
                try std.testing.expectEqual(6, busy_runtime.get("h2_stream_capacity").?.integer);
                try std.testing.expectEqual(3, busy_runtime.get("h2_stream_used").?.integer);
                try std.testing.expectEqual(0, busy_runtime.get("h2_stream_rejected").?.integer);
            }
            if (spec.client == .doh3 or spec.client == .doq) {
                try std.testing.expectEqual(6, busy_runtime.get("quic_stream_capacity").?.integer);
                try std.testing.expectEqual(6, busy_runtime.get("quic_id_range_capacity").?.integer);
                const used = busy_runtime.get("quic_stream_used").?.integer;
                try std.testing.expect(used >= 3 and used <= 6);
                try std.testing.expectEqual(0, busy_runtime.get("quic_stream_rejected").?.integer);
            }
            const busy_upstream = busy_stats.value.object.get("upstreams").?.object.get("held").?.object;
            try std.testing.expectEqual(3, busy_upstream.get("inflight").?.integer);
            try std.testing.expectEqual(0, busy_upstream.get("budget_rejected_total").?.integer);
            for (pending) |query| {
                const response = try runtime.dns.buildHostsResponseWithOptions(query.packet, &.{"192.0.2.1"}, 1, .{}, 60, a);
                defer a.free(response);
                try std.testing.expectEqual(response.len, try runtime.net.sendto(upstream, response, 0, query.peer.sockaddrConst(), query.peer.len));
            }
            for (threads) |thread| thread.join();
            started = 0;
            for (&clients) |*client| {
                if (client.failure) |err| return err;
                const response = client.response.?;
                try std.testing.expectEqual(0, try runtime.dns.response_validation.validateResponseMatchesExpectation(response, try runtime.dns.response_validation.queryExpectation(client.packet)));
                try fixtures.expectSingleAAnswer(response, "pending.capacity.test", "192.0.2.1", 60);
                a.free(response);
                client.response = null;
            }
            var idle = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
            defer idle.deinit(a);
            var idle_stats = try std.json.parseFromSlice(std.json.Value, a, idle.body, .{});
            defer idle_stats.deinit();
            const idle_listener = idle_stats.value.object.get("listeners").?.object.get("pressure").?.object;
            try std.testing.expectEqual(0, idle_listener.get("inflight").?.integer);
            try std.testing.expectEqual(@as(i64, @intCast(3 * (wave + 1))), idle_listener.get("requests").?.integer);
            try std.testing.expectEqual(@as(i64, @intCast(3 * (wave + 1))), idle_listener.get("responses").?.integer);
            const idle_upstream = idle_stats.value.object.get("upstreams").?.object.get("held").?.object;
            try std.testing.expectEqual(0, idle_upstream.get("inflight").?.integer);
            try std.testing.expectEqual(@as(i64, @intCast(3 * (wave + 1))), idle_upstream.get("queries").?.integer);
        }
        try process.stopGracefully(&child);
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    };
}

test "case: every listener protocol fills and reuses shared Q across worker counts" {
    try fullWaves(false);
}

test "case: poll every listener protocol fills and reuses shared Q across worker counts" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    try fullWaves(true);
}

test "case: confirmed DoH auto fallback fills and reuses U over independent H1 connections" {
    const a = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);
    const held = try runtime.socket.socket(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
    defer runtime.socket.close(held);
    try ports.configureReservation(held);
    try runtime.socket.setRecvTimeoutMs(held, 5000);
    var address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try runtime.socket.bind(held, address.sockaddrConst(), address.getOsSockLen());
    try runtime.socket.getsockname(held, address.sockaddrMut(), &address.len);
    const backend = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"backend.log"}}}},
        \\"listeners":[{{"name":"h1","protocol":"doh","address":"127.0.0.1","port":0,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["http/1.1"]}}}}],
        \\"upstreams":[{{"server":{{"name":"held","protocol":"udp","address":"127.0.0.1","port":{d},"timeout":10000}}}}],
        \\"rules":[{{"name":"prime","request":[{{"match":{{"qname":{{"full":["prime.capacity.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
    , .{address.getPort()});
    defer a.free(backend);
    var peer = try process.spawnWithConfig(&tmp, "backend.json", backend);
    defer process.cleanupChild(&peer);
    try process.waitForStartup(&tmp, "backend.log");
    const front = try a.print(
        \\{{"global":{{"log":{{"level":"info","output":"front.log"}}}},
        \\"listeners":[{{"name":"front","protocol":"udp","address":"127.0.0.1","port":0}}],
        \\"upstreams":[{{"server":{{"name":"auto","protocol":"doh","address":"127.0.0.1","port":{d},"query_concurrency":3,"timeout":10000,"tls":{{"insecure_skip_verify":true}}}}}}]}}
    , .{try process.listenerPort(&tmp, "backend.log", "h1")});
    defer a.free(front);
    var child = try process.spawnWithConfig(&tmp, "front.json", front);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "front.log");
    const port = try process.listenerPort(&tmp, "front.log", "front");
    const classic = @import("../support/dns_client_classic.zig");
    try classic.queryDnsOverUdpExpectRcode(port, "prime.capacity.test", 3, 10);
    const client = try runtime.socket.socket(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
    defer runtime.socket.close(client);
    try runtime.socket.setRecvTimeoutMs(client, 5000);
    const target = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    for (0..2) |wave| {
        var pending: [3]Pending = undefined;
        var retained: usize = 0;
        defer for (pending[0..retained]) |query| a.free(query.packet);
        // Hold every response until all U requests reached the peer. A serial queue cannot pass.
        for (&pending, 0..) |*entry, i| {
            const packet = try runtime.buildDnsQuery(a, @intCast(wave * pending.len + i + 1), "pending.capacity.test", 1);
            defer a.free(packet);
            try std.testing.expectEqual(packet.len, try runtime.net.sendto(client, packet, 0, target.sockaddrConst(), target.getOsSockLen()));
            entry.* = try receivePending(held);
            retained += 1;
        }
        try classic.queryDnsOverUdpExpectRcode(port, "prime.capacity.test", 2, 11);
        for (pending) |query| {
            const response = try runtime.dns.buildHostsResponseWithOptions(query.packet, &.{"192.0.2.1"}, 1, .{}, 60, a);
            defer a.free(response);
            try std.testing.expectEqual(response.len, try runtime.net.sendto(held, response, 0, query.peer.sockaddrConst(), query.peer.len));
        }
        var seen: [3]bool = @splat(false);
        for (pending) |_| {
            var buf: [512]u8 = undefined;
            const len = try runtime.net.recv(client, &buf, 0);
            try fixtures.expectSingleAAnswer(buf[0..len], "pending.capacity.test", "192.0.2.1", 60);
            const id = std.mem.readInt(u16, buf[0..2], .big);
            const index = @as(usize, id) -| (wave * pending.len);
            try std.testing.expect(index >= 1 and index <= pending.len and !seen[index - 1]);
            seen[index - 1] = true;
        }
    }
    try process.stopGracefully(&child);
    try process.stopGracefully(&peer);
}
