// Config loader doc examples tests.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

fn tmpConfigPath(allocator: std.mem.Allocator, t: *tmpdir.Tmp) ![]u8 {
    return t.pathAlloc(allocator, "config.json");
}

test "config.loader: cn listener examples parse encrypted listener variants" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    {
        \\      "name": "dot-main",
        \\      "protocol": "dot",
        \\      "address": "0.0.0.0",
        \\      "port": 853,
        \\      "tls": {
        \\        "cert_file": "certs/fullchain.pem",
        \\        "key_file": "certs/privkey.pem",
        \\        "min_version": "1.2"
        \\      }
        \\    },
        \\    {
        \\      "name": "doh-main",
        \\      "protocol": "doh",
        \\      "address": "0.0.0.0",
        \\      "port": 443,
        \\      "tls": {
        \\        "cert_file": "certs/fullchain.pem",
        \\        "key_file": "certs/privkey.pem",
        \\        "min_version": "1.2",
        \\        "alpn_protocols": ["h2", "http/1.1"]
        \\      }
        \\    },
        \\    {
        \\      "name": "doh3-main",
        \\      "protocol": "doh",
        \\      "address": "0.0.0.0",
        \\      "port": 443,
        \\      "tls": {
        \\        "cert_file": "certs/fullchain.pem",
        \\        "key_file": "certs/privkey.pem",
        \\        "alpn_protocols": ["h3"]
        \\      }
        \\    },
        \\    {
        \\      "name": "doq-main",
        \\      "protocol": "doq",
        \\      "address": "0.0.0.0",
        \\      "port": 853,
        \\      "tls": {
        \\        "cert_file": "certs/fullchain.pem",
        \\        "key_file": "certs/privkey.pem"
        \\      }
        \\    }
        \\  ],
        \\  "upstreams": [
        \\    {
        \\      "server": {
        \\        "name": "ali-udp-v4",
        \\        "protocol": "udp",
        \\        "address": "223.5.5.5",
        \\        "port": 53
        \\      }
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 4), parsed.value.listeners.len);
    try std.testing.expect(std.mem.eql(u8, parsed.value.listeners[0].protocol, "dot"));
    try std.testing.expect(std.mem.eql(u8, parsed.value.listeners[1].protocol, "doh"));
    try std.testing.expect(std.mem.eql(u8, parsed.value.listeners[2].protocol, "doh"));
    try std.testing.expect(std.mem.eql(u8, parsed.value.listeners[3].protocol, "doq"));

    const dot_tls = parsed.value.listeners[0].tls orelse return error.TestUnexpectedResult;
    try std.testing.expect(dot_tls.cert_file != null);
    try std.testing.expect(dot_tls.key_file != null);
    try std.testing.expect(dot_tls.min_version != null);
    try std.testing.expect(std.mem.eql(u8, dot_tls.min_version.?, "1.2"));

    const doh_tls = parsed.value.listeners[1].tls orelse return error.TestUnexpectedResult;
    const alpn = doh_tls.alpn_protocols orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 2), alpn.len);
    try std.testing.expect(std.mem.eql(u8, alpn[0], "h2"));
    try std.testing.expect(std.mem.eql(u8, alpn[1], "http/1.1"));
}

test "config.loader: cn upstream examples parse doh and doq servers" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "udp-main", "protocol": "udp", "address": "0.0.0.0", "port": 53 }
        \\  ],
        \\  "upstreams": [
        \\    {
        \\      "server": {
        \\        "name": "google-doh",
        \\        "protocol": "doh",
        \\        "address": "8.8.8.8",
        \\        "port": 443,
        \\        "tls": {
        \\          "server_name": "dns.google",
        \\          "min_version": "1.2",
        \\          "alpn_protocols": ["h2", "http/1.1"],
        \\          "insecure_skip_verify": false
        \\        },
        \\        "timeout": 5000
        \\      }
        \\    },
        \\    {
        \\      "server": {
        \\        "name": "cf-doh-h3",
        \\        "protocol": "doh",
        \\        "address": "1.1.1.1",
        \\        "port": 443,
        \\        "tls": {
        \\          "server_name": "cloudflare-dns.com",
        \\          "min_version": "1.3",
        \\          "alpn_protocols": ["h3"],
        \\          "insecure_skip_verify": false
        \\        },
        \\        "timeout": 5000
        \\      }
        \\    },
        \\    {
        \\      "server": {
        \\        "name": "adguard-doq",
        \\        "protocol": "doq",
        \\        "address": "94.140.14.14",
        \\        "port": 853,
        \\        "tls": {
        \\          "server_name": "dns.adguard-dns.com",
        \\          "min_version": "1.3",
        \\          "insecure_skip_verify": false
        \\        },
        \\        "timeout": 5000
        \\      }
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 3), parsed.value.upstreams.len);

    const doh = parsed.value.upstreams[0].server;
    try std.testing.expect(std.mem.eql(u8, doh.protocol, "doh"));
    try std.testing.expectEqual(@as(u32, 5000), doh.timeout.?);
    try std.testing.expect(std.mem.eql(u8, doh.tls.?.server_name.?, "dns.google"));
    try std.testing.expectEqual(@as(usize, 2), doh.tls.?.alpn_protocols.?.len);

    const doh3 = parsed.value.upstreams[1].server;
    try std.testing.expect(std.mem.eql(u8, doh3.protocol, "doh"));
    try std.testing.expect(std.mem.eql(u8, doh3.tls.?.min_version.?, "1.3"));
    try std.testing.expectEqual(@as(u32, 5000), doh3.timeout.?);

    const doq = parsed.value.upstreams[2].server;
    try std.testing.expect(std.mem.eql(u8, doq.protocol, "doq"));
    try std.testing.expect(std.mem.eql(u8, doq.tls.?.server_name.?, "dns.adguard-dns.com"));
    try std.testing.expectEqual(@as(u32, 5000), doq.timeout.?);
}

test "config.loader: cn upstream group and proxy examples parse" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "udp-main", "protocol": "udp", "address": "0.0.0.0", "port": 53 }
        \\  ],
        \\  "upstreams": [
        \\    {
        \\      "server": {
        \\        "name": "ali-udp",
        \\        "protocol": "udp",
        \\        "address": "223.5.5.5",
        \\        "port": 53
        \\      }
        \\    },
        \\    {
        \\      "server": {
        \\        "name": "quad9-tcp",
        \\        "protocol": "tcp",
        \\        "address": "9.9.9.9",
        \\        "port": 53,
        \\        "timeout": 3000
        \\      }
        \\    },
        \\    {
        \\      "server": {
        \\        "name": "google-doh",
        \\        "protocol": "doh",
        \\        "address": "8.8.8.8",
        \\        "port": 443,
        \\        "tls": {
        \\          "server_name": "dns.google",
        \\          "min_version": "1.2",
        \\          "alpn_protocols": ["h2"]
        \\        },
        \\        "proxy": {
        \\          "address": "127.0.0.1",
        \\          "port": 1080,
        \\          "username": "user",
        \\          "password": "pass"
        \\        }
        \\      }
        \\    },
        \\    {
        \\      "group": {
        \\        "name": "main-group",
        \\        "members": ["ali-udp", "quad9-tcp", "google-doh"],
        \\        "strategy": "failover"
        \\      }
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 4), parsed.value.upstreams.len);
    const proxied = parsed.value.upstreams[2].server;
    const proxy = proxied.proxy orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.eql(u8, proxy.address, "127.0.0.1"));
    try std.testing.expect(std.mem.eql(u8, proxy.username.?, "user"));
    try std.testing.expect(std.mem.eql(u8, proxy.password.?, "pass"));

    const grp = parsed.value.upstreams[3].group;
    try std.testing.expect(std.mem.eql(u8, grp.name, "main-group"));
    try std.testing.expect(std.mem.eql(u8, grp.strategy, "failover"));
    try std.testing.expectEqual(@as(usize, 3), grp.members.len);
}

test "config.loader: cn resource inline examples parse common formats" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "udp-main", "protocol": "udp", "address": "0.0.0.0", "port": 53 }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "ali-udp-v4", "protocol": "udp", "address": "223.5.5.5", "port": 53 } }
        \\  ],
        \\  "resources": [
        \\    {
        \\      "name": "custom-domains",
        \\      "type": "inline",
        \\      "format": "domain_list",
        \\      "source": {
        \\        "data": ["example.com", "internal.local", "/^ad[0-9]+\\./"]
        \\      }
        \\    },
        \\    {
        \\      "name": "office-subnets",
        \\      "type": "inline",
        \\      "format": "addr_list",
        \\      "source": {
        \\        "data": ["192.168.10.0/24", "10.20.0.0/16"]
        \\      }
        \\    },
        \\    {
        \\      "name": "inline-hosts",
        \\      "type": "inline",
        \\      "format": "hosts",
        \\      "source": {
        \\        "data": ["1.2.3.4 ads.example.com", "5.6.7.8 mirror.example.com"]
        \\      }
        \\    }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        {
        \\          "match": { "qname": { "resource": ["custom-domains"] } },
        \\          "actions": [ { "reject": { "rcode": "NXDOMAIN" } } ]
        \\        }
        \\      ]
        \\    },
        \\    {
        \\      "name": "r2",
        \\      "request": [
        \\        {
        \\          "match": { "source_addr": { "resource": ["office-subnets"] } },
        \\          "actions": [ { "forward": { "upstream": "ali-udp-v4" } } ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 3), parsed.value.resources.len);
    try std.testing.expect(parsed.value.resources[0].format == .domain_list);
    try std.testing.expect(parsed.value.resources[1].format == .addr_list);
    try std.testing.expect(parsed.value.resources[2].format == .hosts);
    try std.testing.expectEqual(@as(usize, 3), parsed.value.resources[0].source.@"inline".data.len);
    try std.testing.expectEqual(@as(usize, 2), parsed.value.resources[1].source.@"inline".data.len);
    try std.testing.expectEqual(@as(usize, 2), parsed.value.resources[2].source.@"inline".data.len);
}

test "config.loader: cn resource local and remote examples parse source options" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "udp-main", "protocol": "udp", "address": "0.0.0.0", "port": 53 }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "ali-udp-v4", "protocol": "udp", "address": "223.5.5.5", "port": 53 } }
        \\  ],
        \\  "resources": [
        \\    {
        \\      "name": "local-zone",
        \\      "type": "local",
        \\      "format": "zone_file",
        \\      "source": {
        \\        "path": "rules/example.zone",
        \\        "auto_reload": true,
        \\        "watch_interval": "5s"
        \\      }
        \\    },
        \\    {
        \\      "name": "ad-domains",
        \\      "type": "remote",
        \\      "format": "domain_list",
        \\      "source": {
        \\        "url": "https://example.com/ad-domains.txt",
        \\        "update_interval": "24h",
        \\        "cache_path": ".cache/resources",
        \\        "timeout": "30s",
        \\        "retry": 3
        \\      }
        \\    },
        \\    {
        \\      "name": "ad-domains-no-auto",
        \\      "type": "remote",
        \\      "format": "domain_list",
        \\      "source": {
        \\        "url": "https://example.com/ad-domains-2.txt",
        \\        "update_interval": 0
        \\      }
        \\    },
        \\    {
        \\      "name": "ad-domains-no-retry",
        \\      "type": "remote",
        \\      "format": "domain_list",
        \\      "source": {
        \\        "url": "https://example.com/ad-domains-3.txt",
        \\        "retry": 0
        \\      }
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 4), parsed.value.resources.len);

    const local_src = parsed.value.resources[0].source.local;
    try std.testing.expect(std.mem.eql(u8, local_src.path, "rules/example.zone"));
    try std.testing.expect(local_src.auto_reload);
    try std.testing.expect(std.mem.eql(u8, local_src.watch_interval.?, "5s"));

    const remote_src = parsed.value.resources[1].source.remote;
    try std.testing.expect(std.mem.eql(u8, remote_src.url, "https://example.com/ad-domains.txt"));
    try std.testing.expect(std.mem.eql(u8, remote_src.update_interval, "24h"));
    try std.testing.expect(std.mem.eql(u8, remote_src.cache_path.?, ".cache/resources"));
    try std.testing.expect(std.mem.eql(u8, remote_src.timeout.?, "30s"));
    try std.testing.expectEqual(@as(u32, 3), remote_src.retry);

    const remote_disabled = parsed.value.resources[2].source.remote;
    try std.testing.expect(std.mem.eql(u8, remote_disabled.update_interval, "0"));
    try std.testing.expect(remote_disabled.cache_path == null);
    try std.testing.expect(remote_disabled.timeout == null);
    try std.testing.expectEqual(@as(u32, 0), remote_disabled.retry);

    const remote_no_retry = parsed.value.resources[3].source.remote;
    try std.testing.expect(std.mem.eql(u8, remote_no_retry.update_interval, "1d"));
    try std.testing.expect(remote_no_retry.cache_path == null);
    try std.testing.expect(remote_no_retry.timeout == null);
    try std.testing.expectEqual(@as(u32, 0), remote_no_retry.retry);
}
