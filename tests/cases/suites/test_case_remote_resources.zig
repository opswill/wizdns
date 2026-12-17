// Local process contract tests for case remote resources.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_runtime = @import("../support/dns_client_runtime.zig");
const http_fixture_server = @import("../support/http_fixture_server.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

const waitForAnswerIp = @import("../support/resource_observation.zig").waitForAnswerIp;

fn waitForRequestCount(server: *http_fixture_server.SequencedHttpServer, expected: u32, timeout_ms: u32) !void {
    const start_ns = dns_client_runtime.time.monotonicNs();
    while (server.request_total.load(.seq_cst) < expected) {
        if (dns_client_runtime.time.monotonicNs() - start_ns > @as(u64, timeout_ms) * std.time.ns_per_ms) return error.Timeout;
        dns_client_runtime.time.sleepNs(100 * std.time.ns_per_ms);
    }
}

test "case: remote resource retries after timeout and serves downloaded content" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var http: http_fixture_server.SequencedHttpServer = .{};
    try http.init(std.testing.allocator, &[_]http_fixture_server.HttpFixtureResponse{
        .{ .delay_ms = 1500, .body = "1.2.3.4 remote.retry.test\n" },
        .{ .body = "1.2.3.4 remote.retry.test\n" },
    });
    defer http.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "resources": [{{
        \\    "name": "remote_hosts",
        \\    "type": "remote",
        \\    "format": "hosts",
        \\    "source": {{
        \\      "url": "http://127.0.0.1:{d}/retry",
        \\      "timeout": "1s",
        \\      "retry": 1,
        \\      "update_interval": "0"
        \\    }}
        \\  }}],
        \\  "rules": [{{
        \\    "name": "reply-remote",
        \\    "request": [{{
        \\      "match": {{ "qname": {{ "resource": ["remote_hosts"] }} }},
        \\      "actions": [{{ "reply": {{ "rcode": "NOERROR", "resource": "remote_hosts" }} }}]
        \\    }}]
        \\  }}]
        \\}}
    ,
        .{ listen_port, http.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try waitForAnswerIp(listen_port, "remote.retry.test", "1.2.3.4", 5000);
    try std.testing.expectEqual(@as(u32, 2), http.request_total.load(.seq_cst));
}

test "case: remote resource falls back to cache_path when refresh download fails" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var http: http_fixture_server.SequencedHttpServer = .{};
    try http.init(std.testing.allocator, &[_]http_fixture_server.HttpFixtureResponse{
        .{ .close_without_response = true },
    });
    defer http.deinit();

    const cache_dir = "cache";
    const remote_url = try std.testing.allocator.print("http://127.0.0.1:{d}/cache", .{http.port});
    defer std.testing.allocator.free(remote_url);
    const cache_path = try tmp.pathAlloc(std.testing.allocator, cache_dir);
    defer std.testing.allocator.free(cache_path);
    try @import("wizdns").internals.resources.source.remote_cache.save(std.testing.io, std.testing.allocator, cache_path, "remote_hosts", remote_url, "5.6.7.8 remote.cache.test\n", null, null);

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "resources": [{{
        \\    "name": "remote_hosts",
        \\    "type": "remote",
        \\    "format": "hosts",
        \\    "source": {{
        \\      "url": "http://127.0.0.1:{d}/cache",
        \\      "timeout": "1s",
        \\      "cache_path": "cache",
        \\      "update_interval": "1s"
        \\    }}
        \\  }}],
        \\  "rules": [{{
        \\    "name": "reply-remote",
        \\    "request": [{{
        \\      "match": {{ "qname": {{ "resource": ["remote_hosts"] }} }},
        \\      "actions": [{{ "reply": {{ "rcode": "NOERROR", "resource": "remote_hosts" }} }}]
        \\    }}]
        \\  }}]
        \\}}
    ,
        .{ listen_port, http.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try waitForAnswerIp(listen_port, "remote.cache.test", "5.6.7.8", 5000);
    try waitForRequestCount(&http, 2, 15000);
    try waitForAnswerIp(listen_port, "remote.cache.test", "5.6.7.8", 5000);
    try std.testing.expect(http.request_total.load(.seq_cst) >= 2);
}

test "case: remote resource update_interval refreshes served data" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var http: http_fixture_server.SequencedHttpServer = .{};
    try http.init(std.testing.allocator, &[_]http_fixture_server.HttpFixtureResponse{
        .{ .body = "1.2.3.4 remote.refresh.test\n" },
        .{ .body = "9.9.9.9 remote.refresh.test\n" },
    });
    defer http.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "resources": [{{
        \\    "name": "remote_hosts",
        \\    "type": "remote",
        \\    "format": "hosts",
        \\    "source": {{
        \\      "url": "http://127.0.0.1:{d}/refresh",
        \\      "timeout": "1s",
        \\      "update_interval": "1s"
        \\    }}
        \\  }}],
        \\  "rules": [{{
        \\    "name": "reply-remote",
        \\    "request": [{{
        \\      "match": {{ "qname": {{ "resource": ["remote_hosts"] }} }},
        \\      "actions": [{{ "reply": {{ "rcode": "NOERROR", "resource": "remote_hosts" }} }}]
        \\    }}]
        \\  }}]
        \\}}
    ,
        .{ listen_port, http.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try waitForRequestCount(&http, 2, 15000);
    try waitForAnswerIp(listen_port, "remote.refresh.test", "9.9.9.9", 15000);
    try std.testing.expect(http.request_total.load(.seq_cst) >= 2);
}
