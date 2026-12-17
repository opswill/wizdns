// Local process contract tests for case remote resource proxy.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const http_fixture_server = @import("../support/http_fixture_server.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const socks5_proxy_server = @import("../support/socks5_proxy_server.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

const waitForAnswerIp = @import("../support/resource_observation.zig").waitForAnswerIp;

test "case: remote resource downloads through socks5 proxy" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var http: http_fixture_server.SequencedHttpServer = .{};
    try http.init(std.testing.allocator, &[_]http_fixture_server.HttpFixtureResponse{
        .{ .body = "11.22.33.44 remote.proxy.test\n" },
    });
    defer http.deinit();

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(null);
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [{{ "server": {{ "name": "bootstrap", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "resources": [{{
        \\    "name": "remote_hosts",
        \\    "type": "remote",
        \\    "format": "hosts",
        \\    "source": {{
        \\      "url": "http://127.0.0.1:{d}/proxy-success",
        \\      "timeout": "1s",
        \\      "update_interval": "0",
        \\      "proxy": {{ "address": "127.0.0.1", "port": {d} }}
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
        .{ listen_port, http.port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try waitForAnswerIp(listen_port, "remote.proxy.test", "11.22.33.44", 10_000);
    try std.testing.expect(proxy.connectCount() >= 1);
}

test "case: remote resource proxy auth success path works" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var http: http_fixture_server.SequencedHttpServer = .{};
    try http.init(std.testing.allocator, &[_]http_fixture_server.HttpFixtureResponse{
        .{ .body = "22.33.44.55 remote.proxy.auth.test\n" },
    });
    defer http.deinit();

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(.{ .username = "proxy-user", .password = "proxy-pass" });
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        "{{\n" ++
            "  \"global\": {{ \"log\": {{ \"level\": \"info\", \"output\": \"dns.log\" }} }},\n" ++
            "  \"listeners\": [{{ \"name\": \"udp-main\", \"protocol\": \"udp\", \"address\": \"127.0.0.1\", \"port\": {d} }}],\n" ++
            "  \"upstreams\": [{{ \"server\": {{ \"name\": \"bootstrap\", \"address\": \"127.0.0.1\", \"protocol\": \"udp\", \"port\": 9 }} }}],\n" ++
            "  \"resources\": [{{\n" ++
            "    \"name\": \"remote_hosts\",\n" ++
            "    \"type\": \"remote\",\n" ++
            "    \"format\": \"hosts\",\n" ++
            "    \"source\": {{\n" ++
            "      \"url\": \"http://127.0.0.1:{d}/proxy-auth-success\",\n" ++
            "      \"timeout\": \"1s\",\n" ++
            "      \"update_interval\": \"0\",\n" ++
            "      \"proxy\": {{\n" ++
            "        \"address\": \"127.0.0.1\",\n" ++
            "        \"port\": {d},\n" ++
            "        \"username\": \"proxy-user\",\n" ++
            "        \"password\": \"proxy-pass\"\n" ++
            "      }}\n" ++
            "    }}\n" ++
            "  }}],\n" ++
            "  \"rules\": [{{\n" ++
            "    \"name\": \"reply-remote\",\n" ++
            "    \"request\": [{{\n" ++
            "      \"match\": {{ \"qname\": {{ \"resource\": [\"remote_hosts\"] }} }},\n" ++
            "      \"actions\": [{{ \"reply\": {{ \"rcode\": \"NOERROR\", \"resource\": \"remote_hosts\" }} }}]\n" ++
            "    }}]\n" ++
            "  }}]\n" ++
            "}}\n",
        .{ listen_port, http.port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try waitForAnswerIp(listen_port, "remote.proxy.auth.test", "22.33.44.55", 10_000);
    try std.testing.expect(proxy.authSuccessCount() >= 1);
}

test "case: remote resource proxy auth failure rejects startup before download" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var http: http_fixture_server.SequencedHttpServer = .{};
    try http.init(std.testing.allocator, &[_]http_fixture_server.HttpFixtureResponse{
        .{ .body = "33.44.55.66 remote.proxy.fail.test\n" },
    });
    defer http.deinit();

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(.{ .username = "proxy-user", .password = "proxy-pass" });
    defer proxy.deinit();

    const listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        "{{\n" ++
            "  \"global\": {{ \"log\": {{ \"level\": \"info\", \"output\": \"dns.log\" }} }},\n" ++
            "  \"listeners\": [{{ \"name\": \"udp-main\", \"protocol\": \"udp\", \"address\": \"127.0.0.1\", \"port\": {d} }}],\n" ++
            "  \"upstreams\": [{{ \"server\": {{ \"name\": \"bootstrap\", \"address\": \"127.0.0.1\", \"protocol\": \"udp\", \"port\": 9 }} }}],\n" ++
            "  \"resources\": [{{\n" ++
            "    \"name\": \"remote_hosts\",\n" ++
            "    \"type\": \"remote\",\n" ++
            "    \"format\": \"hosts\",\n" ++
            "    \"source\": {{\n" ++
            "      \"url\": \"http://127.0.0.1:{d}/proxy-auth-fail\",\n" ++
            "      \"timeout\": \"1s\",\n" ++
            "      \"update_interval\": \"0\",\n" ++
            "      \"proxy\": {{\n" ++
            "        \"address\": \"127.0.0.1\",\n" ++
            "        \"port\": {d},\n" ++
            "        \"username\": \"wrong-user\",\n" ++
            "        \"password\": \"wrong-pass\"\n" ++
            "      }}\n" ++
            "    }}\n" ++
            "  }}],\n" ++
            "  \"rules\": [{{\n" ++
            "    \"name\": \"reply-remote\",\n" ++
            "    \"request\": [{{\n" ++
            "      \"match\": {{ \"qname\": {{ \"resource\": [\"remote_hosts\"] }} }},\n" ++
            "      \"actions\": [{{ \"reply\": {{ \"rcode\": \"NOERROR\", \"resource\": \"remote_hosts\" }} }}]\n" ++
            "    }}]\n" ++
            "  }}]\n" ++
            "}}\n",
        .{ listen_port, http.port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, try process_runner.waitForExit(&child, 10000));
    try std.testing.expectEqual(@as(u32, 1), proxy.authFailureCount());
    try std.testing.expectEqual(@as(u32, 0), http.request_total.load(.seq_cst));
    const stderr_log = try tmp.dir().readFileAlloc(std.testing.io, "wizdns-config.json.stderr.log", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(stderr_log);
    try std.testing.expect(std.mem.find(u8, stderr_log, "Socks5AuthFailed") != null);
}
