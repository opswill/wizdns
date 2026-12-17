// Refresh, groups and regex reloads coexist with an incomplete TLS record and full foreground and QUIC storage.
const std = @import("std");
const h2 = @import("wizdns").platform.bindings.http2;
const q = @import("wizdns").platform.bindings.quic;
const quic = @import("../support/quic_flow_peer.zig");
const answers = @import("../../support/asserts/dns_packet_asserts.zig");
const process = @import("../../support/core/process_runner.zig");
const ports = @import("../../support/core/port_reservation.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const Connection = @import("../support/tls_connection.zig").Connection;
const flow = @import("../support/h2_flow_client.zig");
const Observed = flow.Observations(6);
const resources = @import("../support/resource_observation.zig");
const classic = @import("../support/dns_client_classic.zig");

fn receive(fd: runtime.socket.socket_t, name: []const u8, reply: bool) !void {
    const deadline = runtime.net.makeDeadlineNs(5000);
    var packet: [runtime.dns.framing.MAX_PAYLOAD_BYTES]u8 = undefined;
    var peer: runtime.dns_resolve.Address = .{ .storage = std.mem.zeroes(runtime.socket.sockaddr_storage), .len = @sizeOf(runtime.socket.sockaddr_storage) };
    while (true) {
        try runtime.net.waitSocketUntil(fd, @intCast(runtime.poll.POLL.IN), deadline);
        const n = runtime.net.recvfrom(fd, &packet, 0, peer.sockaddrMut(), &peer.len) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            else => return err,
        };
        const expected = try runtime.buildDnsQuery(std.testing.allocator, 0, name, 1);
        defer std.testing.allocator.free(expected);
        var expectation = try runtime.dns.response_validation.queryExpectation(expected);
        const actual = try runtime.dns.response_validation.queryExpectation(packet[0..n]);
        expectation.id = actual.id;
        try std.testing.expectEqualDeep(expectation, actual);
        if (reply) {
            const response = try runtime.dns.buildHostsResponseWithOptions(packet[0..n], &.{"192.0.2.1"}, 1, .{}, 3600, std.testing.allocator);
            defer std.testing.allocator.free(response);
            try std.testing.expectEqual(response.len, try runtime.net.sendto(fd, response, 0, peer.sockaddrConst(), peer.len));
        }
        return;
    }
}

fn finish(conn: *Connection, session: ?*h2.nghttp2_session, observed: *Observed, index: usize, name: []const u8) !void {
    const deadline = runtime.net.makeDeadlineNs(5000).?;
    while (observed.closes[index] == 0) try flow.read(conn, session, deadline);
    try std.testing.expectEqual(1, observed.closes[index]);
    try std.testing.expectEqual(0, observed.codes[index]);
    try std.testing.expectEqual(200, observed.statuses[index]);
    const query = try runtime.buildDnsQuery(std.testing.allocator, @intCast(index + 1), name, 1);
    defer std.testing.allocator.free(query);
    try std.testing.expectEqual(@as(u16, 0), try runtime.dns.response_validation.validateResponseMatchesExpectation(observed.bodies[index][0..observed.lengths[index]], try runtime.dns.response_validation.queryExpectation(query)));
}

fn run(comptime force_poll: bool) !void {
    const a = std.testing.allocator;
    for ([_]usize{ 1, 2, 4 }) |workers| for ([_]usize{ 1, 2 }) |refresh_limit| {
        const fd = try runtime.socket.socketNonBlockingCloseOnExec(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
        defer runtime.socket.close(fd);
        try ports.configureReservation(fd);
        var address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try runtime.socket.bind(fd, address.sockaddrConst(), address.getOsSockLen());
        try runtime.socket.getsockname(fd, address.sockaddrMut(), &address.len);
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls.writeDefaultTlsFixtures(&tmp);
        try tmpdir.writeFile(tmp.dir(), "regex.txt", "/^before[.]resource[.]retention[.]test$/\n");
        const metrics_port = try process.pickEphemeralTcpPort();
        const text: [255]u8 = @splat('x');
        const record = try a.print("{{\"name\":\"joint.retention.test\",\"type\":\"TXT\",\"data\":\"{s}\",\"ttl\":60}}", .{text});
        defer a.free(record);
        const records: [160][]const u8 = @splat(record);
        const joined = try std.mem.join(a, ",", &records);
        defer a.free(joined);
        // Keep refresh pending until explicit teardown instead of racing its 100 ms default.
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}},"cache":{{"refresh_concurrency":{d},"response":{{"max_entries":128,"prefetch_threshold":1.0,"refresh_timeout_ms":60000}}}}}},
            \\"listeners":[{{"name":"main","protocol":"doh","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":1,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h2"]}}}},
            \\{{"name":"doq","protocol":"doq","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":4,"tls":{{"cert_file":"server.crt","key_file":"server.key"}}}},
            \\{{"name":"h3","protocol":"doh","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":4,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["h3"]}}}},
            \\{{"name":"handshake","protocol":"dot","address":"127.0.0.1","port":0,"worker_count":1,"query_concurrency":1,"tls":{{"cert_file":"server.crt","key_file":"server.key"}}}},
            \\{{"name":"probe","protocol":"udp","address":"127.0.0.1","port":0,"worker_count":1,"query_concurrency":1}}],
            \\"upstreams":[{{"server":{{"name":"shared","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":2,"timeout":60000}}}},{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9,"query_concurrency":1}}}},{{"group":{{"name":"group","members":["shared","unused"],"strategy":"failover"}}}}],
            \\"resources":[{{"name":"regex","type":"local","format":"domain_list","source":{{"path":"regex.txt","auto_reload":true,"watch_interval":"1s"}}}}],
            \\"rules":[{{"name":"regex","request":[{{"match":{{"qname":{{"resource":["regex"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}},{{"name":"probe","request":[{{"match":{{"qname":{{"suffix":["resource.retention.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR"}}}}]}}]}},{{"name":"refresh-group","request":[{{"match":{{"qname":{{"full":["first.refresh.test","second.refresh.test"]}}}},"actions":[{{"forward":{{"upstream":"group"}}}}]}}]}},{{"name":"local","request":[{{"match":{{"qname":{{"full":["local.refresh.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR"}}}}]}}]}},
            \\{{"name":"retained","request":[{{"match":{{"qname":{{"full":["joint.retention.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR","answer":[{s}]}}}}]}}]}}]}}
        , .{ metrics_port, refresh_limit, workers, workers, workers, address.getPort(), joined });
        defer a.free(cfg);
        const spawn = if (force_poll) process.spawnWithConfigPoll else process.spawnWithConfig;
        var child = try spawn(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        const probe_port = try process.listenerPort(&tmp, "dns.log", "probe");
        try classic.queryDnsOverUdpExpectRcode(probe_port, "before.resource.retention.test", 3, 0xD100);
        const packet = try runtime.buildDnsQuery(a, 1, "joint.retention.test", 16);
        defer a.free(packet);
        const framed = try a.alloc(u8, packet.len + 2);
        defer a.free(framed);
        std.mem.writeInt(u16, framed[0..2], @intCast(packet.len), .big);
        @memcpy(framed[2..], packet);
        const streams = try a.alloc(quic.Stream, 16);
        defer a.free(streams);
        @memset(streams, .{});
        var peers: [2][3]*quic.Peer = undefined;
        var initialized: [2]usize = @splat(0);
        defer for (&peers, initialized) |*protocol_peers, count| {
            for (protocol_peers[0..count]) |peer| peer.deinit();
        };
        var traces: [2]quic.Trace = @splat(.{});
        var credits: [2]u64 = undefined;
        for (&peers, 0..) |*protocol_peers, pi| {
            const http3 = pi == 1;
            const quic_port = try process.listenerPort(&tmp, "dns.log", if (http3) "h3" else "doq");
            const remote = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, quic_port);
            const fragment: []const u8 = if (http3) &quic.partial_headers else &.{0};
            const active = streams[pi * 8 ..][0..8];
            var used: usize = 0;
            for (protocol_peers, 0..) |*peer, ci| {
                peer.* = try quic.Peer.init(remote, if (http3) .h3 else .doq, ci == 0, null, if (ci == 0) &traces[pi] else null);
                initialized[pi] += 1;
                for (0..@as(usize, if (ci == 1) 3 else 2)) |_| {
                    try peer.*.submitPartial(&active[used], fragment);
                    const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
                    while (active[used].acknowledged_bytes != fragment.len) try peer.*.drive(deadline);
                    used += 1;
                }
            }
            try std.testing.expectEqual(7, used);
            const peer = protocol_peers[0];
            const answer = &active[7];
            try std.testing.expectEqual(0, q.conn_open_bidi_stream(peer.conn.?, &answer.stream_id, answer));
            traces[pi].stream_id = answer.stream_id;
            try peer.submitOpened(answer, if (http3) packet else framed);
            credits[pi] = q.c.ngtcp2_conn_get_streams_bidi_left2(peer.conn.?);
            const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
            while (traces[pi].repeated_frames == 0) try peer.receiveOnly(deadline);
            try std.testing.expect(traces[pi].first_packet != traces[pi].last_packet);
            try std.testing.expectEqual(8, answer.wire_len);
            try std.testing.expect(!answer.fin and answer.closes == 0);
        }
        const port = try process.listenerPort(&tmp, "dns.log", "main");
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
        const names = [_][]const u8{ "first.refresh.test", "second.refresh.test" };
        for (names, 0..) |name, index| {
            try flow.request(&conn, session, @intCast(index + 1), @intCast(2 * index + 1), name, 1);
            try receive(fd, name, true);
            try finish(&conn, session, observed, index, name);
        }
        for (names, 0..) |name, index| {
            try flow.request(&conn, session, @intCast(index + 3), @intCast(2 * index + 5), name, 1);
            try finish(&conn, session, observed, index + 2, name);
            if (index < refresh_limit) try receive(fd, name, false);
        }
        try flow.request(&conn, session, 5, 9, "forward.refresh.test", 1);
        if (refresh_limit == 1) {
            try receive(fd, "forward.refresh.test", false);
        } else {
            const deadline = runtime.net.makeDeadlineNs(5000).?;
            while (observed.closes[4] == 0) try flow.read(&conn, session, deadline);
            try std.testing.expectEqual(1, observed.closes[4]);
            try std.testing.expectEqual(0, observed.codes[4]);
            try std.testing.expectEqual(503, observed.statuses[4]);
            try flow.request(&conn, session, 6, 11, "local.refresh.test", 1);
            try finish(&conn, session, observed, 5, "local.refresh.test");
        }
        var response = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
        defer response.deinit(a);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, response.body, .{});
        defer parsed.deinit();
        const refresh = parsed.value.object.get("refresh").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(refresh_limit)), refresh.get("active").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(2 - refresh_limit)), refresh.get("queue_depth").?.integer);
        try std.testing.expectEqual(2, refresh.get("queue_total").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(refresh_limit)), refresh.get("processed_total").?.integer);
        try std.testing.expectEqual(0, refresh.get("rejected_total").?.integer);
        const listener = parsed.value.object.get("listeners").?.object.get("main").?.object;
        try std.testing.expectEqual(@as(i64, if (refresh_limit == 1) 1 else 0), listener.get("inflight").?.integer);
        try std.testing.expectEqual(@as(i64, if (refresh_limit == 1) 5 else 6), listener.get("requests").?.integer);
        try std.testing.expectEqual(@as(i64, if (refresh_limit == 1) 4 else 5), listener.get("responses").?.integer);
        const admission = listener.get("connections").?.object.get("runtime").?.object;
        try std.testing.expectEqual(1, admission.get("admission_hard_active_units").?.integer);
        try std.testing.expectEqual(0, admission.get("admission_rejected_ingress_queue").?.integer);
        const group = parsed.value.object.get("upstream_groups").?.object.get("group").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(2 + refresh_limit)), group.get("requests").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(2 + refresh_limit)), group.get("members").?.object.get("shared").?.integer);
        try std.testing.expectEqual(0, group.get("members").?.object.get("unused").?.integer);
        try std.testing.expectEqual(0, parsed.value.object.get("upstreams").?.object.get("unused").?.object.get("queries").?.integer);
        const server = parsed.value.object.get("upstreams").?.object.get("shared").?.object;
        try std.testing.expectEqual(2, server.get("inflight").?.integer);
        try std.testing.expectEqual(2, server.get("target_concurrency").?.integer);
        try std.testing.expectEqual(@as(i64, if (refresh_limit == 1) 0 else 1), server.get("budget_rejected_total").?.integer);
        try std.testing.expectEqualStrings("closed", server.get("circuit").?.string);
        try std.testing.expectEqual(0, server.get("penalty_ms").?.integer);
        try std.testing.expectEqual(2, parsed.value.object.get("cache").?.object.get("response").?.object.get("hits").?.integer);
        for ([_][]const u8{ "doq", "h3" }) |name| {
            const retained = parsed.value.object.get("listeners").?.object.get(name).?.object;
            try std.testing.expectEqual(1, retained.get("requests").?.integer);
            try std.testing.expectEqual(1, retained.get("responses").?.integer);
            try std.testing.expectEqual(0, retained.get("inflight").?.integer);
            const storage = retained.get("connections").?.object.get("runtime").?.object;
            try std.testing.expectEqual(3, storage.get("active_units").?.integer);
            try std.testing.expectEqual(8, storage.get("quic_stream_used").?.integer);
            try std.testing.expectEqual(8, storage.get("quic_stream_capacity").?.integer);
            for ([_][]const u8{ "admission_rejected_connections", "admission_rejected_ingress_queue", "admission_rejected_result_queue", "quic_stream_rejected" }) |key| try std.testing.expectEqual(0, storage.get(key).?.integer);
        }
        // Hold the only DoT connection mid-ClientHello through both reloads and shutdown.
        const dot_port = try process.listenerPort(&tmp, "dns.log", "handshake");
        const pending = try runtime.connectLoopbackTcp(dot_port, 2000, null);
        defer runtime.socket.close(pending);
        try runtime.sendAll(pending, &.{ 0x16, 3, 3, 0x40, 0, 1 }, runtime.net.makeDeadlineNs(2000));

        const capture_prefix: [128]u8 = @splat('(');
        const capture_suffix: [128]u8 = @splat(')');
        const captured = try a.print("/^{s}captured{s}[.]resource[.]retention[.]test$/\n", .{ capture_prefix, capture_suffix });
        defer a.free(captured);
        try resources.replaceLocalFile(&tmp, "regex.txt", captured);
        try resources.waitForRcode(probe_port, "captured.resource.retention.test", 3, 8000);
        try classic.queryDnsOverUdpExpectRcode(probe_port, "before.resource.retention.test", 0, 0xD103);
        try resources.replaceLocalFile(&tmp, "regex.txt", "/^after[.]resource[.]retention[.]test$/\n");
        try resources.waitForRcode(probe_port, "after.resource.retention.test", 3, 8000);
        try classic.queryDnsOverUdpExpectRcode(probe_port, "captured.resource.retention.test", 0, 0xD104);
        for (&peers, 0..) |*protocol_peers, pi| {
            const peer = protocol_peers[0];
            const answer = &streams[pi * 8 + 7];
            // Include probes queued during both reloads in the first ACK sent with new credit.
            try peer.receiveAvailable();
            try std.testing.expectEqual(8, answer.wire_len);
            try std.testing.expect(!answer.fin and answer.closes == 0);
            try peer.release(answer);
            const deadline = runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
            while (!answer.fin) try peer.drive(deadline);
            while (q.c.ngtcp2_conn_get_streams_bidi_left2(peer.conn.?) <= credits[pi]) try peer.drive(deadline);
            try std.testing.expectEqual(1, answer.closes);
            const offset: usize = if (pi == 1) 0 else 2;
            if (pi == 1) try std.testing.expectEqual(200, answer.status) else try std.testing.expectEqual(answer.len - 2, std.mem.readInt(u16, answer.bytes[0..2], .big));
            try answers.expectTxtAnswers(answer.bytes[offset..answer.len], packet, 160, 60, &text);
        }
        var released_response = try fixtures.httpGet(metrics_port, "/stats", 5000, a);
        defer released_response.deinit(a);
        var released = try std.json.parseFromSlice(std.json.Value, a, released_response.body, .{});
        defer released.deinit();
        for ([_][]const u8{ "doq", "h3" }) |name| {
            const retained = released.value.object.get("listeners").?.object.get(name).?.object;
            try std.testing.expectEqual(0, retained.get("inflight").?.integer);
            try std.testing.expectEqual(7, retained.get("connections").?.object.get("runtime").?.object.get("quic_stream_used").?.integer);
        }
        try std.testing.expectEqual(@as(i64, if (refresh_limit == 1) 1 else 0), released.value.object.get("listeners").?.object.get("main").?.object.get("inflight").?.integer);
        const handshake = released.value.object.get("listeners").?.object.get("handshake").?.object;
        try std.testing.expectEqual(1, handshake.get("connections").?.object.get("runtime").?.object.get("active_units").?.integer);
        try std.testing.expectEqual(0, handshake.get("requests").?.integer);
        const retained_cache = released.value.object.get("cache").?.object.get("response").?.object;
        try std.testing.expect(retained_cache.get("entries").?.integer >= 2);
        try std.testing.expect(retained_cache.get("bytes").?.integer > 0);
        const resource = released.value.object.get("resources").?.object.get("regex").?.object;
        try std.testing.expectEqualStrings("ready", resource.get("status").?.string);
        try std.testing.expectEqual(1, resource.get("entries").?.integer);
        try std.testing.expectEqual(0, resource.get("updates_error").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(refresh_limit)), released.value.object.get("refresh").?.object.get("active").?.integer);
        try std.testing.expectEqual(2, released.value.object.get("upstreams").?.object.get("shared").?.object.get("inflight").?.integer);
        try process.stopGracefully(&child);
        if (force_poll) try process.expectPollBackend(&tmp, "dns.log");
    };
}

test "case: refresh R stays independent of listener Q while sharing server U" {
    try run(false);
}

test "case: poll refresh R and foreground remain independent with DoQ H3 ACK storage full" {
    try @import("../../support/platform/process_trace.zig").requireSupported();
    try run(true);
}
