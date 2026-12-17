// Local process contract tests for case upstream proxy matrix.

const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_classic = @import("../support/dns_client_classic.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const socks5_proxy_server = @import("../support/socks5_proxy_server.zig");
const upstream_fakes = @import("../support/upstream_fakes.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");

const tls_cert_name = "server.crt";
const tls_key_name = "server.key";

fn allocTlsFixturePaths(tmp: *tmpdir.Tmp) !struct {
    cert_path: []u8,
    key_path: []u8,
} {
    try tls_fixtures.writeDefaultTlsFixtures(tmp);
    const cert_path = try tmp.pathAlloc(std.testing.allocator, tls_cert_name);
    errdefer std.testing.allocator.free(cert_path);
    return .{
        .cert_path = cert_path,
        .key_path = try tmp.pathAlloc(std.testing.allocator, tls_key_name),
    };
}

test "case: udp upstream works through socks5 udp associate" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 9, 8, 7, 6 } } });
    defer upstream.deinit();

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(null);
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{
        \\      "name": "bootstrap",
        \\      "protocol": "udp",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "timeout": 1500
        \\    }} }},
        \\    {{ "server": {{
        \\      "name": "u-udp",
        \\      "protocol": "udp",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "timeout": 1500,
        \\      "proxy": {{ "address": "127.0.0.1", "port": {d} }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "udp-proxy", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-udp.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-udp" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, upstream.port, upstream.port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    const packet = try fixtures.queryDnsOverUdp(listen_port, "proxy-udp.test", 1, 0xD400, 4000, std.testing.allocator);
    defer std.testing.allocator.free(packet);
    try fixtures.expectSingleAAnswer(packet, "proxy-udp.test", "9.8.7.6", 600);
    try std.testing.expect(proxy.udpAssociateCount() >= 1);
}

test "case: udp upstream proxy auth failure blocks query" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream = fixtures.CountingUdpServer{};
    try upstream.init(0, .{ .fixed_a = .{ .ip = .{ 9, 9, 9, 9 } } });
    defer upstream.deinit();

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(.{ .username = "proxy-user", .password = "proxy-pass" });
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{
        \\      "name": "bootstrap",
        \\      "protocol": "udp",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "timeout": 800
        \\    }} }},
        \\    {{ "server": {{
        \\      "name": "u-udp",
        \\      "protocol": "udp",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "timeout": 800,
        \\      "proxy": {{
        \\        "address": "127.0.0.1",
        \\        "port": {d},
        \\        "username": "wrong-user",
        \\        "password": "wrong-pass"
        \\      }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "udp-proxy-auth-fail", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-udp-auth-fail.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-udp" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, upstream.port, upstream.port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcodeWithTimeout(listen_port, "proxy-udp-auth-fail.test", 2, 0xD404, 3000);
    try std.testing.expect(proxy.authFailureCount() >= 1);
    try std.testing.expectEqual(@as(u32, 0), upstream.queryCount());
}

test "case: doq upstream works through socks5 udp associate" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream_tmp = tmpdir.Tmp.init();
    defer upstream_tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&upstream_tmp);

    var bootstrap = fixtures.CountingUdpServer{};
    try bootstrap.init(0, .{ .fixed_a = .{ .ip = .{ 127, 0, 0, 1 } } });
    defer bootstrap.deinit();

    var leaf_upstream = fixtures.CountingUdpServer{};
    try leaf_upstream.init(0, .{ .reject = .{ .rcode = 5 } });
    defer leaf_upstream.deinit();

    var doq_port: u16 = 0;
    const upstream_cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "doq-main", "protocol": "doq", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "{s}", "key_file": "{s}", "min_version": "1.3" }} }}],
        \\  "upstreams": [{{ "server": {{ "name": "leaf", "protocol": "udp", "address": "127.0.0.1", "port": {d} }} }}],
        \\  "rules": []
        \\}}
    ,
        .{ doq_port, tls_cert_name, tls_key_name, leaf_upstream.port },
    );
    defer std.testing.allocator.free(upstream_cfg);

    var upstream_child = try process_runner.spawnWithConfig(&upstream_tmp, "config.json", upstream_cfg);
    defer process_runner.cleanupChild(&upstream_child);
    try process_runner.waitForStartup(&upstream_tmp, "dns.log");
    doq_port = try process_runner.listenerPort(&upstream_tmp, "dns.log", "doq-main");

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(null);
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "bootstrap", "protocol": "udp", "address": "127.0.0.1", "port": {d} }} }},
        \\    {{ "server": {{
        \\      "name": "u-doq",
        \\      "protocol": "doq",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "tls": {{ "insecure_skip_verify": true, "min_version": "1.3" }},
        \\      "timeout": 8000,
        \\      "proxy": {{ "address": "127.0.0.1", "port": {d} }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "doq-proxy", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-doq.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-doq" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, bootstrap.port, doq_port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcodeWithTimeout(listen_port, "proxy-doq.test", 5, 0xD401, 18_000);
    try std.testing.expect(proxy.udpAssociateCount() >= 1);
}

test "case: tcp upstream works through socks5 connect" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var bootstrap = fixtures.CountingUdpServer{};
    try bootstrap.init(0, .{ .fixed_a = .{ .ip = .{ 127, 0, 0, 1 } } });
    defer bootstrap.deinit();

    var upstream = upstream_fakes.TcpUpstreamServer{};
    try upstream.init(0, 5);
    defer upstream.deinit();

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(null);
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "bootstrap", "protocol": "udp", "address": "127.0.0.1", "port": {d} }} }},
        \\    {{ "server": {{
        \\      "name": "u-tcp",
        \\      "protocol": "tcp",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "proxy": {{ "address": "127.0.0.1", "port": {d} }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "tcp-proxy", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-tcp.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-tcp" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, bootstrap.port, upstream.port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "proxy-tcp.test", 5, 0xD402);
    try std.testing.expect(proxy.connectCount() >= 1);
}

test "case: dot upstream supports domain proxy with auth" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const tls_paths = try allocTlsFixturePaths(&tmp);
    defer std.testing.allocator.free(tls_paths.cert_path);
    defer std.testing.allocator.free(tls_paths.key_path);

    var bootstrap = fixtures.CountingUdpServer{};
    try bootstrap.init(0, .{ .fixed_a = .{ .ip = .{ 127, 0, 0, 1 } } });
    defer bootstrap.deinit();

    var upstream = upstream_fakes.DotUpstreamServer{};
    try upstream.init(0, tls_paths.cert_path, tls_paths.key_path, 5);
    defer upstream.deinit();

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(.{ .username = "proxy-user", .password = "proxy-pass" });
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "bootstrap", "protocol": "udp", "address": "127.0.0.1", "port": {d} }} }},
        \\    {{ "server": {{
        \\      "name": "u-dot",
        \\      "protocol": "dot",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "tls": {{ "insecure_skip_verify": true }},
        \\      "proxy": {{
        \\        "address": "proxy.local",
        \\        "port": {d},
        \\        "username": "proxy-user",
        \\        "password": "proxy-pass"
        \\      }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "dot-proxy", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-dot.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-dot" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, bootstrap.port, upstream.port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcode(listen_port, "proxy-dot.test", 5, 0xD403);
    try std.testing.expect(proxy.connectCount() >= 1);
    try std.testing.expect(proxy.authSuccessCount() >= 1);
}

test "case: doh upstream works through socks5 connect" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream_tmp = tmpdir.Tmp.init();
    defer upstream_tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&upstream_tmp);

    var bootstrap = fixtures.CountingUdpServer{};
    try bootstrap.init(0, .{ .fixed_a = .{ .ip = .{ 127, 0, 0, 1 } } });
    defer bootstrap.deinit();

    var doh_port: u16 = 0;
    const upstream_cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "doh-main", "protocol": "doh", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "{s}", "key_file": "{s}" }} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "rules": [{{ "name": "reject-all", "request": [{{ "match": {{ "listener": ["doh-main"] }}, "actions": [{{ "reject": {{ "rcode": "REFUSED" }} }}] }}] }}]
        \\}}
    ,
        .{ doh_port, tls_cert_name, tls_key_name },
    );
    defer std.testing.allocator.free(upstream_cfg);

    var upstream_child = try process_runner.spawnWithConfig(&upstream_tmp, "config-upstream.json", upstream_cfg);
    defer process_runner.cleanupChild(&upstream_child);
    try process_runner.waitForStartup(&upstream_tmp, "dns.log");
    doh_port = try process_runner.listenerPort(&upstream_tmp, "dns.log", "doh-main");

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(null);
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "bootstrap", "protocol": "udp", "address": "127.0.0.1", "port": {d} }} }},
        \\    {{ "server": {{
        \\      "name": "u-doh",
        \\      "protocol": "doh",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "tls": {{ "insecure_skip_verify": true }},
        \\      "timeout": 3000,
        \\      "proxy": {{ "address": "127.0.0.1", "port": {d} }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "doh-proxy", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-doh.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-doh" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, bootstrap.port, doh_port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcodeWithTimeout(listen_port, "proxy-doh.test", 5, 0xD405, 10_000);
    try std.testing.expect(proxy.connectCount() >= 1);
}

test "case: doh1 upstream works through socks5 connect" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream_tmp = tmpdir.Tmp.init();
    defer upstream_tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&upstream_tmp);

    var bootstrap = fixtures.CountingUdpServer{};
    try bootstrap.init(0, .{ .fixed_a = .{ .ip = .{ 127, 0, 0, 1 } } });
    defer bootstrap.deinit();

    var doh_port: u16 = 0;
    const upstream_cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "doh-main", "protocol": "doh", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "{s}", "key_file": "{s}", "alpn_protocols": ["http/1.1"] }} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "rules": [{{ "name": "reject-all", "request": [{{ "match": {{ "listener": ["doh-main"] }}, "actions": [{{ "reject": {{ "rcode": "REFUSED" }} }}] }}] }}]
        \\}}
    ,
        .{ doh_port, tls_cert_name, tls_key_name },
    );
    defer std.testing.allocator.free(upstream_cfg);

    var upstream_child = try process_runner.spawnWithConfig(&upstream_tmp, "config-upstream.json", upstream_cfg);
    defer process_runner.cleanupChild(&upstream_child);
    try process_runner.waitForStartup(&upstream_tmp, "dns.log");
    doh_port = try process_runner.listenerPort(&upstream_tmp, "dns.log", "doh-main");

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(null);
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "bootstrap", "protocol": "udp", "address": "127.0.0.1", "port": {d} }} }},
        \\    {{ "server": {{
        \\      "name": "u-doh1",
        \\      "protocol": "doh",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "tls": {{ "insecure_skip_verify": true, "alpn_protocols": ["http/1.1"] }},
        \\      "timeout": 3000,
        \\      "proxy": {{ "address": "127.0.0.1", "port": {d} }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "doh1-proxy", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-doh1.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-doh1" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, bootstrap.port, doh_port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcodeWithTimeout(listen_port, "proxy-doh1.test", 5, 0xD406, 10_000);
    try std.testing.expect(proxy.connectCount() >= 1);
}

test "case: doh3 upstream works through socks5 udp associate" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var upstream_tmp = tmpdir.Tmp.init();
    defer upstream_tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&upstream_tmp);

    var bootstrap = fixtures.CountingUdpServer{};
    try bootstrap.init(0, .{ .fixed_a = .{ .ip = .{ 127, 0, 0, 1 } } });
    defer bootstrap.deinit();

    var doh3_port: u16 = 0;
    const upstream_cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "doh3-main", "protocol": "doh", "address": "127.0.0.1", "port": {d}, "tls": {{ "cert_file": "{s}", "key_file": "{s}", "min_version": "1.3", "alpn_protocols": ["h3"] }} }}],
        \\  "upstreams": [{{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}],
        \\  "rules": [{{ "name": "reject-all", "request": [{{ "match": {{ "listener": ["doh3-main"] }}, "actions": [{{ "reject": {{ "rcode": "REFUSED" }} }}] }}] }}]
        \\}}
    ,
        .{ doh3_port, tls_cert_name, tls_key_name },
    );
    defer std.testing.allocator.free(upstream_cfg);

    var upstream_child = try process_runner.spawnWithConfig(&upstream_tmp, "config-upstream.json", upstream_cfg);
    defer process_runner.cleanupChild(&upstream_child);
    try process_runner.waitForStartup(&upstream_tmp, "dns.log");
    doh3_port = try process_runner.listenerPort(&upstream_tmp, "dns.log", "doh3-main");

    var proxy = socks5_proxy_server.Socks5ProxyServer{};
    try proxy.init(null);
    defer proxy.deinit();

    var listen_port: u16 = 0;
    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns.log" }} }},
        \\  "listeners": [{{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": {d} }}],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "bootstrap", "protocol": "udp", "address": "127.0.0.1", "port": {d} }} }},
        \\    {{ "server": {{
        \\      "name": "u-doh3",
        \\      "protocol": "doh",
        \\      "address": "127.0.0.1",
        \\      "port": {d},
        \\      "tls": {{ "insecure_skip_verify": true, "min_version": "1.3", "alpn_protocols": ["h3"] }},
        \\      "timeout": 8000,
        \\      "proxy": {{ "address": "127.0.0.1", "port": {d} }}
        \\    }} }}
        \\  ],
        \\  "rules": [{{ "name": "doh3-proxy", "request": [{{ "match": {{ "qname": {{ "full": ["proxy-doh3.test"] }} }}, "actions": [{{ "forward": {{ "upstream": "u-doh3" }} }}] }}] }}]
        \\}}
    ,
        .{ listen_port, bootstrap.port, doh3_port, proxy.port },
    );
    defer std.testing.allocator.free(cfg);

    var child = try process_runner.spawnWithConfig(&tmp, "config.json", cfg);
    defer process_runner.cleanupChild(&child);
    try process_runner.waitForStartup(&tmp, "dns.log");
    listen_port = try process_runner.listenerPort(&tmp, "dns.log", "udp-main");

    try dns_client_classic.queryDnsOverUdpExpectRcodeWithTimeout(listen_port, "proxy-doh3.test", 5, 0xD406, 18_000);
    try std.testing.expect(proxy.udpAssociateCount() >= 1);
}
