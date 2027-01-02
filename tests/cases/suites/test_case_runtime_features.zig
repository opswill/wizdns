// Local process contract tests for case runtime features.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_runtime = @import("../support/dns_client_runtime.zig");
const dns_client_classic = @import("../support/dns_client_classic.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

const LOCAL_QUERY_TIMEOUT_MS: u32 = 5000;

fn waitForSingleAAnswer(listen_port: u16, qname: []const u8, expected_ip: []const u8, expected_ttl: u32, base_id: u16) !void {
    const deadline = dns_client_runtime.time.monotonicNs() + 5 * std.time.ns_per_s;
    var attempt: u16 = 0;
    while (dns_client_runtime.time.monotonicNs() < deadline) : (attempt += 1) {
        const remaining = try dns_client_runtime.net.remainingMs(deadline);
        const packet = try fixtures.queryDnsOverUdp(listen_port, qname, 1, base_id + attempt, @intCast(@min(remaining, LOCAL_QUERY_TIMEOUT_MS)), std.testing.allocator);
        defer std.testing.allocator.free(packet);

        var info = try fixtures.extractSingleAnswerInfo(packet, std.testing.allocator);
        defer info.deinit(std.testing.allocator);
        if (info.ttl == expected_ttl and std.mem.eql(u8, info.ip, expected_ip)) return;
        dns_client_runtime.time.sleepNs(80 * std.time.ns_per_ms);
    }
    return error.Timeout;
}

fn metricsSocket(port: u16) !dns_client_runtime.socket.socket_t {
    const socket = dns_client_runtime.socket;
    const fd = try socket.socket(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    errdefer socket.close(fd);
    const address = dns_client_runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    try socket.connect(fd, address.sockaddrConst(), address.getOsSockLen());
    try socket.setRecvTimeoutMs(fd, 6500);
    return fd;
}

fn metricsSend(fd: dns_client_runtime.socket.socket_t, bytes: []const u8) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const n = try dns_client_runtime.net.send(fd, bytes[offset..], 0);
        if (n == 0) return error.ConnectionClosed;
        offset += n;
    }
}

fn metricsReadClosed(fd: dns_client_runtime.socket.socket_t, expected_status: []const u8) !void {
    var response: [8192]u8 = undefined;
    var used: usize = 0;
    while (true) {
        if (used == response.len) return error.ResponseTooLarge;
        const count = try dns_client_runtime.net.recv(fd, response[used..], 0);
        if (count == 0) break;
        used += count;
    }
    try std.testing.expect(std.mem.startsWith(u8, response[0..used], expected_status));
}

test "case: metrics owner serves fragmented requests rejects oversized headers and expires idle clients" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const port = try process_runner.pickEphemeralTcpPort();
    const cfg = try std.testing.allocator.print(
        \\{{"global":{{"log":{{"level":"info","output":"dns.log"}},"metrics":{{"address":"127.0.0.1","port":{d}}}}},
        \\"listeners":[{{"name":"udp","protocol":"udp","address":"127.0.0.1","port":0}}],
        \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}]}}
    , .{port});
    defer std.testing.allocator.free(cfg);
    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    const socket = dns_client_runtime.socket;
    // An incomplete client must not prevent other sockets from making progress.
    const idle = try metricsSocket(port);
    defer socket.close(idle);
    try metricsSend(idle, "GET /stats HTTP/1.1\r\n");
    for (0..12) |_| {
        const fd = try metricsSocket(port);
        defer socket.close(fd);
        try metricsSend(fd, "GET /stats HTTP/1.1\r\nHost: local");
        try metricsSend(fd, "host\r\n\r\n");
        try metricsReadClosed(fd, "HTTP/1.1 200");
    }
    const oversized = try metricsSocket(port);
    defer socket.close(oversized);
    const header: [4096]u8 = @splat('x');
    try metricsSend(oversized, &header);
    try metricsReadClosed(oversized, "HTTP/1.1 431");
    var byte: [1]u8 = undefined;
    // The owner timer must retire the incomplete request without another read event.
    try std.testing.expectEqual(@as(usize, 0), try dns_client_runtime.net.recv(idle, &byte, 0));
    var stats_resp = try fixtures.httpGet(port, "/stats", 5000, std.testing.allocator);
    defer stats_resp.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), stats_resp.status_code);
}

fn verifyUdpOwnerBurst(port: u16) !void {
    const runtime = dns_client_runtime;
    const fd = try runtime.socket.socket(runtime.socket.AF.INET, runtime.socket.SOCK.DGRAM, runtime.socket.IPPROTO.UDP);
    defer runtime.socket.close(fd);
    try runtime.socket.setRecvTimeoutMs(fd, LOCAL_QUERY_TIMEOUT_MS);
    const address = runtime.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    const query = try runtime.buildDnsQuery(std.testing.allocator, 0, "metrics.test", 1);
    defer std.testing.allocator.free(query);
    // More than one receive/completion turn, then reuse the same listener and slots.
    for (0..2) |round| {
        var seen: [128]bool = @splat(false);
        for (0..seen.len) |index| {
            std.mem.writeInt(u16, query[0..2], @intCast(round * seen.len + index), .big);
            try std.testing.expectEqual(query.len, try runtime.net.sendto(fd, query, 0, address.sockaddrConst(), address.getOsSockLen()));
        }
        for (0..seen.len) |_| {
            var response: [4096]u8 = undefined;
            const size = try runtime.net.recvfrom(fd, &response, 0, null, null);
            const header = try runtime.dns.parseHeader(response[0..size]);
            const base = round * seen.len;
            try std.testing.expect(header.id >= base and header.id < base + seen.len);
            const index = header.id - base;
            try std.testing.expect(!seen[index]);
            seen[index] = true;
            try fixtures.expectSingleAAnswer(response[0..size], "metrics.test", "1.2.3.4", 600);
        }
    }
}

test "case: metrics endpoint exposes listener and upstream counters after UDP bursts" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 1, 2, 3, 4 } } });
    defer upstream.deinit();

    var listen_port: u16 = 0;
    const metrics_port = try process_runner.pickEphemeralTcpPort();
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{
        \\    "log": {{ "level": "info", "output": "dns.log" }},
        \\    "metrics": {{ "address": "127.0.0.1", "port": {d} }}
        \\  }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d}, "query_concurrency": 256 }} }}],
        \\  "rules": [{{ "name": "forward", "request": [{{ "match": {{ "qname": {{ "full": ["metrics.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u1" }} }}] }}] }}]
        \\}}
    ,
        .{ metrics_port, listen_port, upstream.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const packet = try fixtures.queryDnsOverUdp(listen_port, "metrics.test", 1, 0xD201, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(packet);
    try fixtures.expectSingleAAnswer(packet, "metrics.test", "1.2.3.4", 600);

    try verifyUdpOwnerBurst(listen_port);

    var removed_health = try fixtures.httpGet(metrics_port, "/health", 5000, std.testing.allocator);
    defer removed_health.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 404), removed_health.status_code);

    var metrics = try fixtures.httpGet(metrics_port, "/metrics", 5000, std.testing.allocator);
    defer metrics.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), metrics.status_code);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_listener_requests_total", "listener=\"udp-main\"") orelse 0) >= 1);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_upstream_requests_total", "upstream=\"u1\"") orelse 0) >= 1);

    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_upstream_runtime_wait_calls_total", "upstream=\"u1\"") orelse 0) >= 1);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_upstream_runtime_wait_fd_samples_total", "upstream=\"u1\"") orelse 0) >= 1);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_upstream_runtime_wait_fd_peak", "upstream=\"u1\"") orelse 0) >= 1);

    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_listener_runtime_wait_calls_total", "listener=\"udp-main\"") orelse 0) >= 1);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_listener_runtime_wait_ready_entries_total", "listener=\"udp-main\"") orelse 0) >= 1);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_listener_runtime_wait_fd_peak", "listener=\"udp-main\"") orelse 0) >= 2);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_management_runtime_wait_watches", null) orelse 0) >= 1);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_management_runtime_wait_calls_total", null) orelse 0) >= 1);
    var stats = try fixtures.httpGet(metrics_port, "/stats", 5000, std.testing.allocator);
    defer stats.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), stats.status_code);
    var parsed_stats = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, stats.body, .{});
    defer parsed_stats.deinit();
    try std.testing.expect(parsed_stats.value.object.get("listeners").?.object.contains("udp-main"));
    try std.testing.expect(parsed_stats.value.object.get("upstreams").?.object.contains("u1"));
    const management_wait = parsed_stats.value.object.get("management").?.object.get("wait").?.object;
    try std.testing.expect(management_wait.get("watches").?.integer >= 1);
    try std.testing.expect(management_wait.get("calls").?.integer >= 1);
    var management_owners: i64 = 0;
    inline for (.{ "epoll", "kqueue", "iocp", "poll", "wsapoll" }) |kind|
        management_owners += management_wait.get("backend_instances").?.object.get(kind).?.integer;
    try std.testing.expectEqual(@as(i64, 1), management_owners);
    try std.testing.expect(management_wait.get("ready_objects").?.integer >= 0);
    try std.testing.expect(management_wait.get("retiring_watches").?.integer >= 0);
    const wait = parsed_stats.value.object.get("upstreams").?.object.get("u1").?.object.get("runtime").?.object.get("wait").?.object;
    try std.testing.expect(wait.get("calls").?.integer >= 1);
    try std.testing.expect(wait.get("fd_peak").?.integer >= 1);
    var upstream_waits: i64 = 0;
    inline for (.{ "epoll", "kqueue", "iocp", "poll", "wsapoll" }) |kind|
        upstream_waits += wait.get("backend_calls").?.object.get(kind).?.integer;
    try std.testing.expectEqual(wait.get("calls").?.integer, upstream_waits);
    try std.testing.expectEqual(@as(i64, 0), wait.get("backend_calls").?.object.get("unknown").?.integer);
    const server = parsed_stats.value.object.get("server").?.object;
    try std.testing.expect(server.get("memory_peak_rss_mb").?.float >= server.get("memory_rss_mb").?.float);
    try std.testing.expect(server.get("memory_peak_rss_mb").?.float > 0);
    try std.testing.expectEqualStrings(@import("test_paths").version, server.get("version").?.string);
    const instance_id = server.get("instance_id").?.string;
    try std.testing.expectEqual(@as(usize, 32), instance_id.len);
    for (instance_id) |digit| try std.testing.expect(std.ascii.isHex(digit));
    try std.testing.expect(parsed_stats.value.object.get("listeners").?.object.get("udp-main").?.object.get("runtime_generation").?.integer >= 1);
    const listener_runtime = parsed_stats.value.object.get("listeners").?.object.get("udp-main").?.object.get("connections").?.object.get("runtime").?.object;
    const listener_wait = listener_runtime.get("wait").?.object;
    try std.testing.expect(listener_wait.get("calls").?.integer >= 1);
    try std.testing.expect(listener_wait.get("ready_entries").?.integer >= 1);
    try std.testing.expect(listener_wait.get("fd_peak").?.integer >= 2);
    const listener_backends = listener_wait.get("backend_calls").?.object;
    try std.testing.expectEqual(@as(i64, 0), listener_backends.get("unknown").?.integer);
    var known_waits: i64 = 0;
    inline for (.{ "epoll", "kqueue", "iocp", "poll", "wsapoll" }) |kind| known_waits += listener_backends.get(kind).?.integer;
    try std.testing.expectEqual(listener_wait.get("calls").?.integer, known_waits);
    var live_owners: i64 = 0;
    inline for (.{ "epoll", "kqueue", "iocp", "poll", "wsapoll" }) |kind| live_owners += listener_wait.get("backend_instances").?.object.get(kind).?.integer;
    try std.testing.expectEqual(@as(i64, 1), live_owners);
}

test "case: ECS edits and a conditional response reply preserve cache hits" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 2, 3, 4, 5 } } });
    defer upstream.deinit();

    var listen_port: u16 = 0;
    const metrics_port = try process_runner.pickEphemeralTcpPort();
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{
        \\    "log": {{ "level": "info", "output": "dns.log" }},
        \\    "metrics": {{ "address": "127.0.0.1", "port": {d} }},
        \\    "cache": {{
        \\      "max_entries": 128, "min_ttl": 5, "max_ttl": 60, "negative_max_ttl": 30
        \\    }}
        \\  }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}],
        \\  "rules": [{{ "name": "forward", "request": [{{ "match": {{ "qname": {{ "full": ["cache-hit.test"] }} }}, "actions": [{{ "modify": {{ "set": {{ "edns": {{ "ecs": "192.0.2.0/24" }} }} }} }}, {{ "forward": {{ "upstream": "u1" }} }}] }}],
        \\    "response": [{{ "match": {{ "rcode": ["SERVFAIL"] }}, "actions": [{{ "reply": {{ "rcode": "NXDOMAIN" }} }}] }}] }}]
        \\}}
    ,
        .{ metrics_port, listen_port, upstream.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const first = try fixtures.queryDnsOverUdp(listen_port, "cache-hit.test", 1, 0xD202, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(first);
    const second = try fixtures.queryDnsOverUdp(listen_port, "cache-hit.test", 1, 0xD203, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(second);

    try fixtures.expectSingleAAnswer(first, "cache-hit.test", "2.3.4.5", 600);
    try fixtures.expectSingleAAnswer(second, "cache-hit.test", "2.3.4.5", 60);
    try std.testing.expectEqual(@as(u32, 1), upstream.queryCount());
}

test "case: NXDOMAIN without SOA is not cached" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .reject = .{ .rcode = 3 } });
    defer upstream.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{
        \\    "log": {{ "level": "info", "output": "dns.log" }},
        \\    "cache": {{ "max_entries": 128, "min_ttl": 0, "max_ttl": 60, "negative_max_ttl": 30 }}
        \\  }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}],
        \\  "rules": [{{ "name": "forward", "request": [{{ "match": {{ "qname": {{ "full": ["neg.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u1" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, upstream.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "neg.test", 3, 0xD204);
    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "neg.test", 3, 0xD205);
    try std.testing.expectEqual(@as(u32, 2), upstream.queryCount());
}

test "case: stale_ttl serves stale response after ttl expiry" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 7, 7, 7, 7 }, .ttl = 1 } });
    defer upstream.deinit();

    var listen_port: u16 = 0;
    const metrics_port = try process_runner.pickEphemeralTcpPort();
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{
        \\    "log": {{ "level": "info", "output": "dns.log" }},
        \\    "metrics": {{ "address": "127.0.0.1", "port": {d} }},
        \\    "cache": {{ "max_entries": 128, "min_ttl": 0, "max_ttl": 60, "negative_max_ttl": 30, "stale_ttl": 30 }}
        \\  }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}],
        \\  "rules": [{{ "name": "forward", "request": [{{ "match": {{ "qname": {{ "full": ["stale.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u1" }} }}] }}] }}]
        \\}}
    ,
        .{ metrics_port, listen_port, upstream.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const first = try fixtures.queryDnsOverUdp(listen_port, "stale.test", 1, 0xD206, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(first);
    dns_client_runtime.time.sleepNs(1200 * std.time.ns_per_ms);
    const second = try fixtures.queryDnsOverUdp(listen_port, "stale.test", 1, 0xD207, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(second);
    try fixtures.expectSingleAAnswer(first, "stale.test", "7.7.7.7", 1);
    try fixtures.expectSingleAAnswer(second, "stale.test", "7.7.7.7", 30);

    var metrics = try fixtures.httpGet(metrics_port, "/metrics", 5000, std.testing.allocator);
    defer metrics.deinit(std.testing.allocator);
    try std.testing.expect((fixtures.findPrometheusMetricValue(metrics.body, "wizdns_cache_stale_hits_total", null) orelse 0) >= 1);
}

test "case: cache prefetch refreshes cached answer" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 8, 8, 8, 8 }, .ttl = 30 } });
    defer upstream.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{
        \\    "log": {{ "level": "info", "output": "dns.log" }},
        \\    "cache": {{ "max_entries": 128, "min_ttl": 0, "max_ttl": 30, "negative_max_ttl": 30, "prefetch_threshold": 1.0 }}
        \\  }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}],
        \\  "rules": [{{
        \\    "name": "forward",
        \\    "request": [{{ "match": {{ "qname": {{ "full": ["prefetch.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u1" }} }}] }}],
        \\    "response": [{{ "match": {{ "answer": {{ "type": ["A"] }} }}, "actions": [{{ "modify": {{ "set": {{ "ttl": 7 }} }} }}, {{ "accept": {{}} }}] }}]
        \\  }}]
        \\}}
    ,
        .{ listen_port, upstream.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const first = try fixtures.queryDnsOverUdp(listen_port, "prefetch.test", 1, 0xD208, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(first);
    try fixtures.expectSingleAAnswer(first, "prefetch.test", "8.8.8.8", 7);

    upstream.setBehavior(.{ .fixed_a = .{ .ip = .{ 9, 9, 9, 9 }, .ttl = 30 } });

    const cached = try fixtures.queryDnsOverUdp(listen_port, "prefetch.test", 1, 0xD209, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(cached);
    try fixtures.expectSingleAAnswer(cached, "prefetch.test", "8.8.8.8", 7);

    try waitForSingleAAnswer(listen_port, "prefetch.test", "9.9.9.9", 7, 0xD210);
    const refreshed = try fixtures.queryDnsOverUdp(listen_port, "prefetch.test", 1, 0xD211, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(refreshed);
    try fixtures.expectSingleAAnswer(refreshed, "prefetch.test", "9.9.9.9", 7);
    try std.testing.expect(upstream.queryCount() >= 2);
}

test "case: default cache refreshes while request and response policies bypass storage" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 3, 4, 5, 6 } } });
    defer upstream.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{
        \\    "log": {{ "level": "info", "output": "dns.log" }},
        \\    "cache": {{ "max_entries": 128, "min_ttl": 5, "max_ttl": 60, "negative_max_ttl": 30, "prefetch_threshold": 1.0 }}
        \\  }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": {d} }} }}],
        \\  "rules": [
        \\    {{ "name": "bypass", "request": [
        \\      {{ "match": {{ "qname": {{ "full": ["dynamic.test"] }} }}, "actions": [
        \\        {{ "modify": {{ "set": {{ "cache": false }} }} }}, {{ "forward": {{ "upstream": "u1" }} }}
        \\      ] }} ], "response": [
        \\      {{ "match": {{ "answer": {{ "type": ["A"] }} }}, "actions": [
        \\        {{ "modify": {{ "set": {{ "cache": true }} }} }}, {{ "accept": {{}} }}
        \\      ] }} ] }},
        \\    {{ "name": "no-store", "request": [
        \\      {{ "match": {{ "qname": {{ "full": ["response.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u1" }} }}] }} ],
        \\      "response": [{{ "match": {{ "answer": {{ "type": ["A"] }} }}, "actions": [
        \\        {{ "modify": {{ "set": {{ "cache": true }} }} }},
        \\        {{ "modify": {{ "set": {{ "cache": false, "ttl": 90 }} }} }}, {{ "accept": {{}} }}
        \\      ] }} ] }}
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

    for (0..2) |i| {
        const dynamic = try fixtures.queryDnsOverUdp(listen_port, "dynamic.test", 1, @intCast(100 + i), LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
        defer std.testing.allocator.free(dynamic);
        try fixtures.expectSingleAAnswer(dynamic, "dynamic.test", "3.4.5.6", 600);
        const response = try fixtures.queryDnsOverUdp(listen_port, "response.test", 1, @intCast(200 + i), LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
        defer std.testing.allocator.free(response);
        try fixtures.expectSingleAAnswer(response, "response.test", "3.4.5.6", 90);
    }
    try std.testing.expectEqual(4, upstream.queryCount());
    const first = try fixtures.queryDnsOverUdp(listen_port, "default.test", 1, 0xD220, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(first);
    upstream.setBehavior(.{ .fixed_a = .{ .ip = .{ 4, 5, 6, 7 } } });
    const second = try fixtures.queryDnsOverUdp(listen_port, "default.test", 1, 0xD221, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
    defer std.testing.allocator.free(second);

    try fixtures.expectSingleAAnswer(first, "default.test", "3.4.5.6", 600);
    try fixtures.expectSingleAAnswer(second, "default.test", "3.4.5.6", 60);
    try waitForSingleAAnswer(listen_port, "default.test", "4.5.6.7", 60, 0xD222);
    try std.testing.expect(upstream.queryCount() >= 6);
}

test "case: SRS matches DNS presentation bytes without implicit IDNA or UTF-8 conversion" {
    const samples = @import("../../support/srs_samples.zig");
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "raw.srs", samples.samples[1]);
    try tmpdir.writeFile(tmp.dir(), "wire.srs", samples.wire);
    const cfg =
        \\{
        \\  "global":{"log":{"level":"info","output":"dns.log"}},
        \\  "listeners":[{"name":"udp-main","protocol":"udp","address":"127.0.0.1","port":0}],
        \\  "upstreams":[{"server":{"name":"dummy","protocol":"udp","address":"127.0.0.1","port":9}}],
        \\  "resources":[
        \\    {"name":"raw","type":"local","format":"sing_box","source":{"path":"raw.srs"}},
        \\    {"name":"wire","type":"local","format":"sing_box","source":{"path":"wire.srs"}}
        \\  ],
        \\  "rules":[{"name":"names","request":[
        \\    {"match":{"qname":{"resource":["raw","wire"]}},"actions":[{"reject":{"rcode":"NXDOMAIN"}}]},
        \\    {"match":{"qtype":["A"]},"actions":[{"reject":{"rcode":"REFUSED"}}]}
        \\  ]}]
        \\}
    ;
    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    const port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");
    for ([_][]const u8{ "中文.test", "中文.wire", "XN--FIQ228C.test", "a\\.b.test", "a.b.test", "x\\.s.test" }, [_]u8{ 5, 3, 3, 3, 5, 5 }) |name, rcode| {
        const response = try fixtures.queryDnsOverUdp(port, name, 1, 0xabcd, LOCAL_QUERY_TIMEOUT_MS, std.testing.allocator);
        defer std.testing.allocator.free(response);
        try std.testing.expect(response.len >= 12);
        try std.testing.expectEqual(rcode, response[3] & 15);
    }
}
