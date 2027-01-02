// Config validator proxy tests.

const std = @import("std");
const wizdns = @import("wizdns");

const config = wizdns.config;

test "config.validator: proxy credentials require 1 to 255 bytes in both owners" {
    const cases = [_]struct { credential: []const u8, valid: bool }{
        .{ .credential = "", .valid = false },
        .{ .credential = "a", .valid = true },
        .{ .credential = &@as([255]u8, @splat('a')), .valid = true },
        .{ .credential = &@as([256]u8, @splat('a')), .valid = false },
        .{ .credential = &@as([254]u8, @bitCast(@as([127][2]u8, @splat("é".*)))) ++ "a", .valid = true },
        .{ .credential = &@as([256]u8, @bitCast(@as([128][2]u8, @splat("é".*)))), .valid = false },
    };
    for (cases) |case| {
        for ([_]bool{ false, true }) |remote| {
            for ([_]bool{ false, true }) |password_field| {
                const username = if (password_field) "user" else case.credential;
                const password = if (password_field) case.credential else "pass";
                const upstreams = [_]config.types.Upstream{
                    upstreamServerWithProxy("bootstrap", "9.9.9.9", 53, null),
                    upstreamServerWithProxy("proxied", "1.1.1.1", 53, .{
                        .address = "127.0.0.1",
                        .port = 1080,
                        .username = username,
                        .password = password,
                    }),
                };
                const resources = [_]config.types.ResourceConfig{.{
                    .name = "remote-domains",
                    .type = .remote,
                    .format = .domain_list,
                    .source = .{ .remote = .{
                        .url = "https://example.com/list.txt",
                        .proxy = .{
                            .address = "127.0.0.1",
                            .port = 1080,
                            .username = username,
                            .password = password,
                        },
                    } },
                }};
                const cfg = config.types.Config{
                    .listeners = &.{minimalListener(53615)},
                    .upstreams = if (remote) upstreams[0..1] else &upstreams,
                    .resources = if (remote) &resources else &.{},
                };
                if (case.valid) {
                    try config.validator.validate(&cfg, std.testing.allocator);
                } else {
                    try std.testing.expectError(error.InvalidProxyAuthConfig, config.validator.validate(&cfg, std.testing.allocator));
                }
            }
        }
    }
}

fn minimalListener(port: u16) config.types.Listener {
    return .{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = port, .tls = null };
}

fn upstreamServerWithProxy(
    name: []const u8,
    upstream_addr: []const u8,
    upstream_port: u16,
    proxy: ?config.types.ProxyConfig,
) config.types.Upstream {
    return .{ .server = .{
        .name = name,
        .address = upstream_addr,
        .protocol = "udp",
        .port = upstream_port,
        .proxy = proxy,
    } };
}

test "config.validator: proxy address may be domain" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53610);
    const bootstrap = upstreamServerWithProxy("bootstrap", "9.9.9.9", 53, null);
    const up = upstreamServerWithProxy("u1", "1.1.1.1", 53, .{
        .address = "proxy.local",
        .port = 1080,
    });

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{ bootstrap, up },
        .rules = &[_]config.types.Rule{},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try config.validator.validate(&cfg, allocator);
}

test "config.validator: proxy domain requires direct upstream server" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53613);
    const up = upstreamServerWithProxy("u1", "1.1.1.1", 53, .{
        .address = "proxy.local",
        .port = 1080,
    });

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.NoDirectServerUpstream, config.validator.validate(&cfg, allocator));
}

test "config.validator: proxy username/password must appear together" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53611);

    {
        const up = upstreamServerWithProxy("u1", "1.1.1.1", 53, .{
            .address = "127.0.0.1",
            .port = 1080,
            .username = "user",
            .password = null,
        });

        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{up},
            .rules = &[_]config.types.Rule{},
            .resources = &[_]config.types.ResourceConfig{},
            .global = null,
        };

        try std.testing.expectError(error.InvalidProxyAuthConfig, config.validator.validate(&cfg, allocator));
    }

    {
        const up = upstreamServerWithProxy("u1", "1.1.1.1", 53, .{
            .address = "127.0.0.1",
            .port = 1080,
            .username = null,
            .password = "pass",
        });

        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{up},
            .rules = &[_]config.types.Rule{},
            .resources = &[_]config.types.ResourceConfig{},
            .global = null,
        };

        try std.testing.expectError(error.InvalidProxyAuthConfig, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: proxy with user/pass is accepted" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53612);
    const bootstrap = upstreamServerWithProxy("bootstrap", "9.9.9.9", 53, null);
    const up = upstreamServerWithProxy("u1", "1.1.1.1", 53, .{
        .address = "127.0.0.1",
        .port = 1080,
        .username = "user",
        .password = "pass",
    });

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{ bootstrap, up },
        .rules = &[_]config.types.Rule{},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try config.validator.validate(&cfg, allocator);
}

test "config.validator: remote resource proxy follows upstream proxy auth rules" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53614);
    const bootstrap = upstreamServerWithProxy("bootstrap", "9.9.9.9", 53, null);

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{bootstrap},
            .rules = &[_]config.types.Rule{},
            .resources = &[_]config.types.ResourceConfig{.{
                .name = "remote-domains",
                .type = .remote,
                .format = .domain_list,
                .source = .{ .remote = .{
                    .url = "https://example.com/list.txt",
                    .proxy = .{
                        .address = "proxy.local",
                        .port = 1080,
                        .username = "user",
                    },
                } },
            }},
            .global = null,
        };

        try std.testing.expectError(error.InvalidProxyAuthConfig, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{bootstrap},
            .rules = &[_]config.types.Rule{},
            .resources = &[_]config.types.ResourceConfig{.{
                .name = "remote-domains",
                .type = .remote,
                .format = .domain_list,
                .source = .{ .remote = .{
                    .url = "https://example.com/list.txt",
                    .proxy = .{
                        .address = "proxy.local",
                        .port = 1080,
                        .username = "user",
                        .password = "pass",
                    },
                } },
            }},
            .global = null,
        };

        try config.validator.validate(&cfg, allocator);
    }
}

test "config.validator: ip-proxied tcp/dot/non-h3 doh upstreams do not require direct bootstrap" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53615);
    const h2_alpn = [_][]const u8{"h2"};
    const h1_h2_alpn = [_][]const u8{ "h2", "http/1.1" };

    const valid_cases = [_]config.types.Upstream{
        .{ .server = .{
            .name = "proxied-tcp",
            .protocol = "tcp",
            .address = "1.1.1.1",
            .port = 53,
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "proxied-dot",
            .protocol = "dot",
            .address = "1.1.1.1",
            .port = 853,
            .proxy = .{ .address = "::1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "proxied-doh-h2",
            .protocol = "doh",
            .address = "1.1.1.1",
            .port = 443,
            .tls = .{ .alpn_protocols = &h2_alpn },
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "proxied-doh-h1-h2",
            .protocol = "doh",
            .address = "1.1.1.1",
            .port = 443,
            .tls = .{ .alpn_protocols = &h1_h2_alpn },
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
    };

    for (valid_cases) |up| {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{up},
            .rules = &[_]config.types.Rule{},
            .resources = &[_]config.types.ResourceConfig{},
            .global = null,
        };
        try std.testing.expect(!config.validator.requiresBootstrapUpstream(&cfg));
        try config.validator.validate(&cfg, allocator);
    }
}

test "config.validator: udp/doq/h3-capable proxied upstreams require direct bootstrap" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53616);
    const h3_alpn = [_][]const u8{ "h3", "h2" };

    const requiring_cases = [_]config.types.Upstream{
        .{ .server = .{
            .name = "proxied-udp",
            .protocol = "udp",
            .address = "1.1.1.1",
            .port = 53,
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "proxied-doq",
            .protocol = "doq",
            .address = "1.1.1.1",
            .port = 853,
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "proxied-doh-default",
            .protocol = "doh",
            .address = "1.1.1.1",
            .port = 443,
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "proxied-doh-h3",
            .protocol = "doh",
            .address = "1.1.1.1",
            .port = 443,
            .tls = .{ .alpn_protocols = &h3_alpn },
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "proxied-tcp-domain",
            .protocol = "tcp",
            .address = "1.1.1.1",
            .port = 53,
            .proxy = .{ .address = "proxy.local", .port = 1080 },
        } },
    };

    for (requiring_cases) |up| {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{up},
            .rules = &[_]config.types.Rule{},
            .resources = &[_]config.types.ResourceConfig{},
            .global = null,
        };
        try std.testing.expect(config.validator.requiresBootstrapUpstream(&cfg));
        try std.testing.expectError(error.NoDirectServerUpstream, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: remote resource bootstrap requirement follows direct domain and proxy host" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53617);
    const proxied_tcp = config.types.Upstream{ .server = .{
        .name = "proxied-tcp",
        .protocol = "tcp",
        .address = "1.1.1.1",
        .port = 53,
        .proxy = .{ .address = "127.0.0.1", .port = 1080 },
    } };

    // Direct remote download with domain URL requires bootstrap.
    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{proxied_tcp},
            .resources = &[_]config.types.ResourceConfig{.{
                .name = "remote-direct-domain",
                .type = .remote,
                .format = .domain_list,
                .source = .{ .remote = .{
                    .url = "https://example.com/list.txt",
                } },
            }},
        };
        try std.testing.expect(config.validator.requiresBootstrapUpstream(&cfg));
        try std.testing.expectError(error.NoDirectServerUpstream, config.validator.validate(&cfg, allocator));
    }

    // Remote download via IP SOCKS5 proxy resolves target hostname remotely and needs no bootstrap.
    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{proxied_tcp},
            .resources = &[_]config.types.ResourceConfig{.{
                .name = "remote-ip-proxy",
                .type = .remote,
                .format = .domain_list,
                .source = .{ .remote = .{
                    .url = "https://example.com/list.txt",
                    .proxy = .{ .address = "127.0.0.1", .port = 1080 },
                } },
            }},
        };
        try std.testing.expect(!config.validator.requiresBootstrapUpstream(&cfg));
        try config.validator.validate(&cfg, allocator);
    }

    // Direct remote download with IP literal URL needs no bootstrap.
    for ([_][]const u8{ "http://127.0.0.1:8080/list.txt", "http://[::1]:8080/list.txt" }) |url| {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{lst},
            .upstreams = &[_]config.types.Upstream{proxied_tcp},
            .resources = &[_]config.types.ResourceConfig{.{
                .name = "remote-direct-ip",
                .type = .remote,
                .format = .domain_list,
                .source = .{ .remote = .{
                    .url = url,
                } },
            }},
        };
        try std.testing.expect(!config.validator.requiresBootstrapUpstream(&cfg));
        try config.validator.validate(&cfg, allocator);
    }
}
