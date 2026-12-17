// Mixed DoH overload leaves each protocol's independent Q=1 listener able to complete business paths.
const std = @import("std");
const h2 = @import("wizdns").platform.bindings.http2;
const process = @import("../../support/core/process_runner.zig");
const ports = @import("../../support/core/port_reservation.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const tls = @import("../../support/tls/fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const async_query = @import("../../support/dns/async_query.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const Connection = @import("../support/tls_connection.zig").Connection;
const flow = @import("../support/h2_flow_client.zig");
const Observed = flow.Observations(5);
const listener_matrix = @import("../../support/listener_matrix.zig");
const Protocol = @FieldType(runtime.client_mod.protocol.ProtocolConfig, "protocol");

fn snapshot(port: u16) !std.json.Parsed(std.json.Value) {
    var response = try fixtures.httpGet(port, "/stats", 5000, std.testing.allocator);
    defer response.deinit(std.testing.allocator);
    return std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}

test "case: mixed listener admission precedes cache rules and continuations without blocking another listener" {
    const a = std.testing.allocator;
    var pending: fixtures.CountingUdpServer = .{};
    try pending.init(0, .no_response);
    defer pending.deinit();
    var ready: fixtures.CountingUdpServer = .{};
    try ready.init(0, .{ .fixed_a = .{ .ip = .{ 192, 0, 2, 1 } } });
    defer ready.deinit();
    var failed: fixtures.CountingUdpServer = .{};
    try failed.init(0, .no_response);
    defer failed.deinit();
    for ([_]usize{ 1, 2, 4 }) |workers| for (listener_matrix.cases) |spec| {
        var reservation = try ports.reserve(1);
        defer reservation[0].deinit();
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try tls.writeDefaultTlsFixtures(&tmp);
        const metrics_port = try process.pickEphemeralTcpPort();
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}},"cache":{{"response":{{"max_entries":128}}}}}},
            \\"listeners":[{{"name":"mixed","protocol":"doh","address":"127.0.0.1","port":{d},"worker_count":{d},"query_concurrency":5,"tls":{{"cert_file":"server.crt","key_file":"server.key","alpn_protocols":["http/1.1","h2","h3"]}}}},
            \\{{"name":"other","protocol":"{s}","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":1{s}}}],
            \\"upstreams":[{{"server":{{"name":"pending","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":8,"timeout":60000}}}},
            \\{{"server":{{"name":"ready","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":1}}}},
            \\{{"server":{{"name":"failed","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":1,"timeout":250}}}},
            \\{{"group":{{"name":"failover","strategy":"failover","members":["failed","ready"]}}}},
            \\{{"group":{{"name":"race","strategy":"race","members":["pending","ready"]}}}}],
            \\"rules":[
            \\{{"name":"reply","request":[{{"match":{{"qname":{{"full":["reply.budget.test"]}}}},"actions":[{{"reply":{{"rcode":"NOERROR"}}}}]}}]}},
            \\{{"name":"reject","request":[{{"match":{{"qname":{{"full":["reject.budget.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}},
            \\{{"name":"drop","request":[{{"match":{{"qname":{{"full":["drop.budget.test"]}}}},"actions":[{{"reject":{{"drop":true}}}}]}}]}},
            \\{{"name":"request-mark","request":[{{"match":{{"qname":{{"full":["request.budget.test"]}}}},"actions":[{{"continue":{{"mark":"request"}}}}]}}]}},
            \\{{"name":"request-final","request":[{{"match":{{"mark":"request"}},"actions":[{{"reply":{{"rcode":"NOERROR"}}}}]}}]}},
            \\{{"name":"response-first","request":[{{"match":{{"qname":{{"full":["response.budget.test"]}}}},"actions":[{{"forward":{{"upstream":"ready"}}}}]}}],"response":[{{"match":{{"rcode":["0"]}},"actions":[{{"continue":{{"mark":"response"}}}}]}}]}},
            \\{{"name":"response-final","request":[{{"match":{{"mark":"response"}},"actions":[{{"reply":{{"rcode":"NOERROR"}}}}]}}]}},
            \\{{"name":"ready","request":[{{"match":{{"qname":{{"full":["cache.budget.test","forward.budget.test"]}}}},"actions":[{{"forward":{{"upstream":"ready"}}}}]}}]}},
            \\{{"name":"failover","request":[{{"match":{{"qname":{{"full":["failover.budget.test"]}}}},"actions":[{{"forward":{{"upstream":"failover"}}}}]}}]}},
            \\{{"name":"race","request":[{{"match":{{"qname":{{"full":["race.budget.test"]}}}},"actions":[{{"forward":{{"upstream":"race"}}}}]}}]}},
            \\{{"name":"pending","request":[{{"match":{{"qname":{{"full":["pending.budget.test"]}}}},"actions":[{{"forward":{{"upstream":"pending"}}}}]}}]}}]}}
        , .{ metrics_port, reservation[0].port, workers, spec.protocol, workers, spec.tls_json, pending.port, ready.port, failed.port });
        defer a.free(cfg);
        reservation[0].deinit();
        var child = try process.spawnWithConfig(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        const port = reservation[0].port;
        const other_port = try process.listenerPort(&tmp, "dns.log", "other");
        var drivers: [3]runtime.client_mod.async_driver.AsyncDriver = undefined;
        var initialized: usize = 0;
        defer for (drivers[0..initialized]) |driver| driver.deinit();
        for (&drivers, [_]Protocol{ .doh1, .doh2, .doh3 }) |*driver, protocol| {
            driver.* = try runtime.client_factory.createAsyncDriver(std.testing.io, a, .{
                .protocol = protocol,
                .request_capacity = 16,
                .address = "127.0.0.1",
                .port = port,
                .tls_config = .{ .insecure_skip_verify = true },
                .timeout_ms = 5000,
            });
            initialized += 1;
        }
        const cached = try runtime.buildDnsQuery(a, 1, "cache.budget.test", 1);
        defer a.free(cached);
        for (1..3) |token| {
            const response = try async_query.query(drivers[1], cached, a, 5000, token, "BUDGET01".*);
            defer a.free(response);
            try std.testing.expectEqual(0, try runtime.dns.response_validation.validateResponseMatchesExpectation(response, try runtime.dns.response_validation.queryExpectation(cached)));
        }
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
        for (0..5) |i| try flow.request(&conn, session, @intCast(i + 1), @intCast(2 * i + 1), "pending.budget.test", 1);
        const ping: [8]u8 = @splat(0);
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_ping(session, 0, &ping));
        try flow.flush(&conn, session);
        const deadline = runtime.net.makeDeadlineNs(5000).?;
        while (observed.ping_acks == 0) try flow.read(&conn, session, deadline);
        var before = try snapshot(metrics_port);
        defer before.deinit();
        const initial = before.value.object.get("listeners").?.object.get("mixed").?.object.get("connections").?.object.get("runtime").?.object;
        try std.testing.expectEqual(5, initial.get("inflight_jobs").?.integer);
        try std.testing.expectEqual(1, before.value.object.get("cache").?.object.get("response").?.object.get("hits").?.integer);
        const names = [_][]const u8{ "cache", "reply", "reject", "drop", "request", "response", "forward", "failover", "race" };
        for (drivers) |driver| for (names, 0..) |name, i| {
            const domain = try a.print("{s}.budget.test", .{name});
            defer a.free(domain);
            const packet = try runtime.buildDnsQuery(a, @intCast(i + 10), domain, 1);
            defer a.free(packet);
            try std.testing.expectError(error.HttpError, async_query.query(driver, packet, a, 5000, i + 10, "BUDGET02".*));
        };
        var overloaded = try snapshot(metrics_port);
        defer overloaded.deinit();
        const load = overloaded.value.object.get("listeners").?.object.get("mixed").?.object.get("connections").?.object.get("runtime").?.object;
        try std.testing.expectEqual(5, load.get("inflight_jobs").?.integer);
        try std.testing.expectEqual(5, load.get("admission_hard_active_units").?.integer);
        try std.testing.expectEqual(@as(i64, 3 * names.len), load.get("admission_rejected_ingress_queue").?.integer);
        try std.testing.expectEqual(0, load.get("admission_rejected_connections").?.integer);
        try std.testing.expectEqual(before.value.object.get("rules").?.object.get("total_evaluations").?.integer, overloaded.value.object.get("rules").?.object.get("total_evaluations").?.integer);
        try std.testing.expectEqual(1, overloaded.value.object.get("cache").?.object.get("response").?.object.get("hits").?.integer);
        const other_driver = try runtime.client_factory.createAsyncDriver(std.testing.io, a, .{
            .protocol = switch (spec.client) {
                inline else => |client| @field(Protocol, @tagName(client)),
            },
            .request_capacity = 16,
            .address = "127.0.0.1",
            .port = other_port,
            .tls_config = .{ .insecure_skip_verify = true },
            .timeout_ms = 5000,
        });
        defer other_driver.deinit();
        const available = [_][]const u8{ "cache", "cache", "reply", "reject", "request", "response", "forward", "failover", "race" };
        for (available, 0..) |name, i| {
            const domain = try a.print("{s}.budget.test", .{name});
            defer a.free(domain);
            const packet = try runtime.buildDnsQuery(a, @intCast(i + 30), domain, 1);
            defer a.free(packet);
            const response = try async_query.query(other_driver, packet, a, 5000, i + 30, "BUDGET03".*);
            defer a.free(response);
            try std.testing.expectEqual(@as(u4, if (std.mem.eql(u8, name, "reject")) 3 else 0), try runtime.dns.response_validation.validateResponseMatchesExpectation(response, try runtime.dns.response_validation.queryExpectation(packet)));
            if (std.mem.eql(u8, name, "failover") or std.mem.eql(u8, name, "race")) try fixtures.expectSingleAAnswer(response, domain, "192.0.2.1", 600);
        }
        const dropped = try runtime.buildDnsQuery(a, 100, "drop.budget.test", 1);
        defer a.free(dropped);
        const recovery = try runtime.buildDnsQuery(a, 101, "reply.budget.test", 1);
        defer a.free(recovery);
        const recovered = spec.client != .doh1;
        const recovery_response: ?[]const u8 = blk: {
            if (spec.client == .tcp or spec.client == .dot) {
                // Observe the next frame on the idle connection without inventing a FIFO response for the silent drop.
                const bytes = try a.alloc(u8, dropped.len + recovery.len + 4);
                defer a.free(bytes);
                var offset: usize = 0;
                for ([_][]const u8{ dropped, recovery }) |packet| {
                    std.mem.writeInt(u16, bytes[offset..][0..2], @intCast(packet.len), .big);
                    @memcpy(bytes[offset + 2 ..][0..packet.len], packet);
                    offset += packet.len + 2;
                }
                const drop_tls: ?*runtime.tls_context.TLSSession = if (spec.client == .dot) dot: {
                    const client: *runtime.client_mod.dot.DotAsyncDriver = @ptrCast(@alignCast(other_driver.ptr));
                    break :dot &client.tls_session.?;
                } else null;
                const fd = other_driver.pollFd().?.fd;
                const drop_deadline = runtime.net.makeDeadlineNs(5000);
                if (drop_tls) |value| try runtime.transport_io.tlsWriteAll(value, bytes, 5000) else try runtime.net.sendAll(fd, bytes, drop_deadline);
                var prefix: [2]u8 = undefined;
                if (drop_tls) |value| try runtime.tlsReadExact(value, &prefix, drop_deadline) else try runtime.recvExact(fd, &prefix, drop_deadline);
                const response = try a.alloc(u8, std.mem.readInt(u16, &prefix, .big));
                errdefer a.free(response);
                if (drop_tls) |value| try runtime.tlsReadExact(value, response, drop_deadline) else try runtime.recvExact(fd, response, drop_deadline);
                break :blk response;
            }
            const drop_error: anyerror = switch (spec.client) {
                .udp => error.Timeout,
                .doh2 => error.HttpError,
                else => error.ConnectionClosed,
            };
            try std.testing.expectError(drop_error, async_query.query(other_driver, dropped, a, if (spec.client == .udp) 500 else 5000, 100, "BUDGET04".*));
            if (!recovered) break :blk null;
            break :blk try async_query.query(other_driver, recovery, a, 5000, 101, "BUDGET05".*);
        };
        defer if (recovery_response) |response| a.free(response);
        if (recovery_response) |response| try std.testing.expectEqual(0, try runtime.dns.response_validation.validateResponseMatchesExpectation(response, try runtime.dns.response_validation.queryExpectation(recovery)));
        var after = try snapshot(metrics_port);
        defer after.deinit();
        const listeners = after.value.object.get("listeners").?.object;
        try std.testing.expectEqual(5, listeners.get("mixed").?.object.get("inflight").?.integer);
        const other = listeners.get("other").?.object;
        try std.testing.expectEqual(@as(i64, available.len + 1) + @intFromBool(recovered), other.get("requests").?.integer);
        try std.testing.expectEqual(@as(i64, available.len) + @intFromBool(recovered), other.get("responses").?.integer);
        try std.testing.expectEqual(0, other.get("inflight").?.integer);
        try std.testing.expectEqual(1, after.value.object.get("actions").?.object.get("drop").?.integer);
        const other_runtime = other.get("connections").?.object.get("runtime").?.object;
        try std.testing.expectEqual(1, other_runtime.get("admission_hard_active_units").?.integer);
        try std.testing.expectEqual(0, other_runtime.get("admission_rejected_ingress_queue").?.integer);
        try std.testing.expectEqual(0, other_runtime.get("admission_rejected_connections").?.integer);
        try std.testing.expectEqual(2, after.value.object.get("cache").?.object.get("response").?.object.get("hits").?.integer);
        const upstreams = after.value.object.get("upstreams").?.object;
        try std.testing.expectEqual(6, upstreams.get("pending").?.object.get("queries").?.integer);
        try std.testing.expectEqual(6, upstreams.get("ready").?.object.get("queries").?.integer);
        try std.testing.expectEqual(1, upstreams.get("failed").?.object.get("queries").?.integer);
        for ([_][]const u8{ "pending", "ready", "failed" }) |name| {
            const upstream = upstreams.get(name).?.object;
            try std.testing.expectEqual(0, upstream.get("budget_rejected_total").?.integer);
        }
        for ([_][]const u8{ "ready", "failed" }) |name| try std.testing.expectEqual(0, upstreams.get(name).?.object.get("inflight").?.integer);
        const groups = after.value.object.get("upstream_groups").?.object;
        for ([_][]const u8{ "failover", "race" }) |name| {
            const group = groups.get(name).?.object;
            try std.testing.expectEqual(1, group.get("requests").?.integer);
            try std.testing.expectEqual(@as(usize, 2), group.get("members").?.object.count());
            var members = group.get("members").?.object.iterator();
            while (members.next()) |member| try std.testing.expectEqual(1, member.value_ptr.integer);
        }
        const race = groups.get("race").?.object.get("race").?.object;
        try std.testing.expectEqual(2, race.get("submitted").?.integer);
        try std.testing.expectEqual(1, race.get("canceled").?.integer);
        try std.testing.expectEqual(1, race.get("winners").?.integer);
        try std.testing.expectEqual(1, race.get("winner_index_sum").?.integer);
        try std.testing.expectEqual(2, race.get("last_parallelism").?.integer);
        try process.stopGracefully(&child);
    };
}
