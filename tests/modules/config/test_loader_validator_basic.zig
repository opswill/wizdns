// Config loader validator basic tests.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

fn tmpConfigPath(allocator: std.mem.Allocator, t: *tmpdir.Tmp) ![]u8 {
    return t.pathAlloc(allocator, "config.json");
}

test "config.loader: listeners type must be array" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": {},
        \\  "upstreams": []
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidListenersType, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: qname matcher must be object (DomainMatcher)" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    // 中文说明：这里故意写错 match.qname 的类型（数组），应在 parser 阶段报错。
    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53535, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 1 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "bad-qname",
        \\      "request": [
        \\        {
        \\          "match": { "qname": ["example.com"] },
        \\          "actions": [ { "reject": { "rcode": "3" } } ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidDomainMatcherFormat, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: upstream server rejects unknown fields" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53536, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53, "unknown_field": 123 } }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.UnknownConfigField, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: upstream entry must contain exactly one wrapper" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53536, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    {
        \\      "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 },
        \\      "group": { "name": "g1", "members": ["u1"], "strategy": "failover" }
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidUpstreamFormat, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: parses default and bootstrap upstream names" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53536, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } },
        \\    { "server": { "name": "u2", "address": "127.0.0.2", "protocol": "udp", "port": 53 } },
        \\    { "group": { "name": "g1", "members": ["u1", "u2"], "strategy": "failover" } }
        \\  ],
        \\  "default_upstream": "g1",
        \\  "bootstrap_upstream": "u1"
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    const parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqualStrings("g1", parsed.value.default_upstream.?);
    try std.testing.expectEqualStrings("u1", parsed.value.bootstrap_upstream.?);
}

test "config.loader: rule name must be string" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53536, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": 123,
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "reject": { "rcode": "3" } } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidRuleName, config.loader.load(std.testing.io, allocator, path));
}

test "config.validator: empty listeners/upstreams" {
    const allocator = std.testing.allocator;

    // 1) listeners 为空
    const cfg1 = config.types.Config{ .listeners = &[_]config.types.Listener{}, .upstreams = &[_]config.types.Upstream{} };
    try std.testing.expectError(error.EmptyListeners, config.validator.validate(&cfg1, allocator));

    // 2) upstreams 为空（需要至少一个 listener）
    const lst = config.types.Listener{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 53537, .tls = null };
    const cfg2 = config.types.Config{ .listeners = &[_]config.types.Listener{lst}, .upstreams = &[_]config.types.Upstream{} };
    try std.testing.expectError(error.EmptyUpstreams, config.validator.validate(&cfg2, allocator));
}

test "config.validator: unsupported listener protocol" {
    const allocator = std.testing.allocator;

    const lst = config.types.Listener{ .name = "l1", .protocol = "nope", .address = "127.0.0.1", .port = 53538, .tls = null };

    // upstreams 只要非空即可绕过 EmptyUpstreams
    const dummy_server = config.types.Upstream{ .server = .{ .name = "u", .address = "127.0.0.1", .protocol = "udp", .port = 1 } };
    const cfg = config.types.Config{ .listeners = &[_]config.types.Listener{lst}, .upstreams = &[_]config.types.Upstream{dummy_server} };

    try std.testing.expectError(error.UnsupportedListenerProtocol, config.validator.validate(&cfg, allocator));
}

test "config.validator: doh-h3/doq listeners require tls" {
    const allocator = std.testing.allocator;

    const dummy_server = config.types.Upstream{ .server = .{ .name = "u", .address = "127.0.0.1", .protocol = "udp", .port = 1 } };

    // 1) DoH/3 via doh + ALPN
    {
        const lst = config.types.Listener{ .name = "l-doh3", .protocol = "doh", .address = "127.0.0.1", .port = 54443, .tls = null };
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{dummy_server},
        };
        try std.testing.expectError(error.TLSConfigRequired, config.validator.validate(&cfg, allocator));
    }

    // 2) DoQ
    {
        const lst = config.types.Listener{ .name = "l-doq", .protocol = "doq", .address = "127.0.0.1", .port = 54853, .tls = null };
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{dummy_server},
        };
        try std.testing.expectError(error.TLSConfigRequired, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: doq listener only allows TLS 1.3 while doh accepts h3 alpn" {
    const allocator = std.testing.allocator;

    const dummy_server = config.types.Upstream{ .server = .{ .name = "u", .address = "127.0.0.1", .protocol = "udp", .port = 1 } };

    {
        const doh_tls = config.types.ListenerTLSConfig{
            .cert_file = "dummy.crt",
            .key_file = "dummy.key",
            .min_version = "1.2",
            .alpn_protocols = &[_][]const u8{"h3"},
        };
        const doq_tls = config.types.ListenerTLSConfig{ .cert_file = "dummy.crt", .key_file = "dummy.key", .min_version = "1.2" };
        const listeners = [_]config.types.Listener{
            .{ .name = "l-doh3", .protocol = "doh", .address = "127.0.0.1", .port = 54445, .tls = doh_tls },
            .{ .name = "l-doq", .protocol = "doq", .address = "127.0.0.1", .port = 54446, .tls = doq_tls },
        };
        const cfg = config.types.Config{
            .listeners = &listeners,
            .upstreams = &[_]config.types.Upstream{dummy_server},
        };
        try std.testing.expectError(error.InvalidTlsMinVersion, config.validator.validate(&cfg, allocator));
    }

    {
        const doh_tls = config.types.ListenerTLSConfig{
            .cert_file = "dummy.crt",
            .key_file = "dummy.key",
            .min_version = "1.3",
            .alpn_protocols = &[_][]const u8{"h3"},
        };
        const doq_tls = config.types.ListenerTLSConfig{ .cert_file = "dummy.crt", .key_file = "dummy.key", .min_version = "1.3" };
        const listeners = [_]config.types.Listener{
            .{ .name = "l-doh3", .protocol = "doh", .address = "127.0.0.1", .port = 54447, .tls = doh_tls },
            .{ .name = "l-doq", .protocol = "doq", .address = "127.0.0.1", .port = 54448, .tls = doq_tls },
        };
        const cfg = config.types.Config{
            .listeners = &listeners,
            .upstreams = &[_]config.types.Upstream{dummy_server},
        };
        try config.validator.validate(&cfg, allocator);
    }
}

test "config.validator: udp bind conflict includes doh-h3/doq" {
    const allocator = std.testing.allocator;

    const tls = config.types.ListenerTLSConfig{ .cert_file = "dummy.crt", .key_file = "dummy.key" };
    const doh3_tls = config.types.ListenerTLSConfig{ .cert_file = "dummy.crt", .key_file = "dummy.key", .alpn_protocols = &[_][]const u8{"h3"} };
    const dummy_server = config.types.Upstream{ .server = .{ .name = "u", .address = "127.0.0.1", .protocol = "udp", .port = 1 } };

    // udp 与 doh(h3) 同端口冲突（同为 UDP family）
    {
        const l1 = config.types.Listener{ .name = "l-udp", .protocol = "udp", .address = "127.0.0.1", .port = 53539, .tls = null };
        const l2 = config.types.Listener{ .name = "l-doh3", .protocol = "doh", .address = "127.0.0.1", .port = 53539, .tls = doh3_tls };
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{ l1, l2 },
            .upstreams = &[_]config.types.Upstream{dummy_server},
        };
        try std.testing.expectError(error.ListenerBindConflict, config.validator.validate(&cfg, allocator));
    }

    // doh(h3) 与 doq 同端口冲突（同为 UDP family）
    {
        const l1 = config.types.Listener{ .name = "l-doh3", .protocol = "doh", .address = "127.0.0.1", .port = 53540, .tls = doh3_tls };
        const l2 = config.types.Listener{ .name = "l-doq", .protocol = "doq", .address = "127.0.0.1", .port = 53540, .tls = tls };
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{ l1, l2 },
            .upstreams = &[_]config.types.Upstream{dummy_server},
        };
        try std.testing.expectError(error.ListenerBindConflict, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: doh stream and doh h3 can share same port" {
    const allocator = std.testing.allocator;

    const doh_tls = config.types.ListenerTLSConfig{ .cert_file = "dummy.crt", .key_file = "dummy.key", .alpn_protocols = &[_][]const u8{"h2"} };
    const doh3_tls = config.types.ListenerTLSConfig{ .cert_file = "dummy.crt", .key_file = "dummy.key", .alpn_protocols = &[_][]const u8{"h3"} };
    const dummy_server = config.types.Upstream{ .server = .{ .name = "u", .address = "127.0.0.1", .protocol = "udp", .port = 1 } };

    const l1 = config.types.Listener{ .name = "l-doh", .protocol = "doh", .address = "127.0.0.1", .port = 54444, .tls = doh_tls };
    const l2 = config.types.Listener{ .name = "l-doh3", .protocol = "doh", .address = "127.0.0.1", .port = 54444, .tls = doh3_tls };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{ l1, l2 },
        .upstreams = &[_]config.types.Upstream{dummy_server},
    };

    try config.validator.validate(&cfg, allocator);
}

test "config.validator: upstream doh resolves by alpn and rejects unsupported alpn lists" {
    const allocator = std.testing.allocator;

    const listener = config.types.Listener{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 53541, .tls = null };

    {
        const upstreams = [_]config.types.Upstream{
            .{ .server = .{
                .name = "u-doh-default",
                .address = "1.1.1.1",
                .protocol = "doh",
                .port = 443,
                .tls = .{ .server_name = "cloudflare-dns.com" },
            } },
        };
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{listener},
            .upstreams = &upstreams,
        };
        try config.validator.validate(&cfg, allocator);
    }

    {
        const upstreams = [_]config.types.Upstream{
            .{ .server = .{
                .name = "u-doh-h1",
                .address = "1.1.1.1",
                .protocol = "doh",
                .port = 443,
                .tls = .{
                    .server_name = "cloudflare-dns.com",
                    .alpn_protocols = &[_][]const u8{ "http/1.1", "h2" },
                },
            } },
        };
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{listener},
            .upstreams = &upstreams,
        };
        try config.validator.validate(&cfg, allocator);
    }

    {
        const upstreams = [_]config.types.Upstream{
            .{ .server = .{
                .name = "u-doh-bad",
                .address = "1.1.1.1",
                .protocol = "doh",
                .port = 443,
                .tls = .{
                    .server_name = "cloudflare-dns.com",
                    .alpn_protocols = &[_][]const u8{"imap"},
                },
            } },
        };
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{listener},
            .upstreams = &upstreams,
        };
        try std.testing.expectError(error.InvalidUpstreamTlsConfig, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: upstream mTLS certificate and key must be paired" {
    const allocator = std.testing.allocator;
    const listener = config.types.Listener{ .name = "local", .protocol = "udp", .address = "127.0.0.1", .port = 53542 };

    const tls_configs = [_]config.types.TLSConfig{
        .{ .cert_file = "client.crt" },
        .{ .key_file = "client.key" },
    };
    for (tls_configs) |tls| {
        const upstreams = [_]config.types.Upstream{.{ .server = .{
            .name = "dot",
            .address = "1.1.1.1",
            .protocol = "dot",
            .port = 853,
            .tls = tls,
        } }};
        const cfg = config.types.Config{
            .listeners = &.{listener},
            .upstreams = &upstreams,
        };
        try std.testing.expectError(error.InvalidUpstreamTlsConfig, config.validator.validate(&cfg, allocator));
    }
}
