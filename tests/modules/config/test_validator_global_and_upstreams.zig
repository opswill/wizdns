// Config validator global and upstreams tests.

const std = @import("std");
const wizdns = @import("wizdns");

const config = wizdns.config;
const runtime_limits = wizdns.runtime.limits;

fn minimalListener(port: u16) config.types.Listener {
    return .{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = port, .tls = null };
}

fn upstreamServer(name: []const u8, address: []const u8, port: u16) config.types.Upstream {
    return .{ .server = .{ .name = name, .address = address, .protocol = "udp", .port = port } };
}

fn proxiedUpstreamServer(name: []const u8, address: []const u8, port: u16) config.types.Upstream {
    return .{ .server = .{ .name = name, .address = address, .protocol = "udp", .port = port, .proxy = .{ .address = "127.0.0.1", .port = 1080 } } };
}

fn upstreamGroup(name: []const u8, members: []const []const u8, strategy: []const u8) config.types.Upstream {
    return .{ .group = .{ .name = name, .members = members, .strategy = strategy } };
}

test "config.validator: cache min_ttl cannot exceed max_ttl" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .global = .{ .cache = .{ .max_entries = 128, .min_ttl = 600, .max_ttl = 300 } },
        .listeners = &[_]config.types.Listener{minimalListener(53571)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };

    try std.testing.expectError(error.InvalidCacheTtlRange, config.validator.validate(&cfg, allocator));
}

test "config.validator: cache prefetch_threshold must be within range" {
    const allocator = std.testing.allocator;

    var cfg = config.types.Config{
        .global = .{ .cache = .{ .max_entries = 128 } },
        .listeners = &[_]config.types.Listener{minimalListener(53572)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };
    for ([_]f64{ -0.1, 0, 1.5 }) |threshold| {
        cfg.global.?.cache.?.prefetch_threshold = threshold;
        try std.testing.expectError(error.InvalidPrefetchThreshold, config.validator.validate(&cfg, allocator));
    }
    cfg.global.?.cache.?.prefetch_threshold = 1;
    cfg.global.?.cache.?.stale_ttl = 0;
    try std.testing.expectError(error.InvalidCacheTtlRange, config.validator.validate(&cfg, allocator));
}

test "config.validator: enabled cache object requires at least one capacity limit" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .global = .{ .cache = .{ .min_ttl = 1 } },
        .listeners = &[_]config.types.Listener{minimalListener(53577)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };

    try std.testing.expectError(error.InvalidCacheSize, config.validator.validate(&cfg, allocator));
}

test "config.validator: cache accepts request time ranges" {
    const allocator = std.testing.allocator;
    const windows = [_]config.types.TimeRange{.{ .start_minutes = 0, .end_minutes = 1439 }};
    const requests = [_]config.types.RequestRule{.{
        .match = .{ .time_range = &windows },
        .actions = &.{.{ .forward = .{ .upstream = "u1" } }},
    }};
    const rules = [_]config.types.Rule{.{ .name = "timed", .request = &requests }};
    const cfg = config.types.Config{
        .global = .{ .cache = .{ .max_entries = 128 } },
        .listeners = &[_]config.types.Listener{minimalListener(53578)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &rules,
    };

    try config.validator.validate(&cfg, allocator);
}

test "config.validator: cache requires positive limits" {
    const allocator = std.testing.allocator;

    {
        const cfg = config.types.Config{
            .global = .{ .cache = .{ .max_entries = 0 } },
            .listeners = &[_]config.types.Listener{minimalListener(53575)},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidCacheSize, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .global = .{ .cache = .{ .max_size = 0 } },
            .listeners = &[_]config.types.Listener{minimalListener(53576)},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidCacheSize, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: runtime limit fields must be positive" {
    const allocator = std.testing.allocator;

    {
        const cfg = config.types.Config{
            .global = .{ .cache = .{ .refresh_concurrency = 0, .max_entries = 128 } },
            .listeners = &[_]config.types.Listener{minimalListener(53570)},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{.{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 53569, .worker_count = 0 }},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{.{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 53568, .query_concurrency = 0 }},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{minimalListener(53567)},
            .upstreams = &[_]config.types.Upstream{.{ .server = .{ .name = "u1", .address = "127.0.0.1", .protocol = "udp", .port = 53, .query_concurrency = 0 } }},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: runtime limit fields must not exceed hard bounds" {
    const allocator = std.testing.allocator;

    {
        const cfg = config.types.Config{
            .global = .{ .cache = .{ .refresh_concurrency = runtime_limits.MAX_REFRESH_CONCURRENCY + 1, .max_entries = 128 } },
            .listeners = &[_]config.types.Listener{minimalListener(53566)},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{.{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 53565, .worker_count = runtime_limits.MAX_LISTENER_WORKER_COUNT + 1 }},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{.{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 53564, .query_concurrency = runtime_limits.MAX_LISTENER_QUERY_CONCURRENCY + 1 }},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{minimalListener(53563)},
            .upstreams = &[_]config.types.Upstream{.{ .server = .{ .name = "u1", .address = "127.0.0.1", .protocol = "udp", .port = 53, .query_concurrency = runtime_limits.MAX_UPSTREAM_QUERY_CONCURRENCY + 1 } }},
        };
        try std.testing.expectError(error.InvalidRuntimeLimit, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: log rotate requires at least one trigger" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .global = .{ .log = .{ .level = "info", .output = "dns.log", .rotate = .{} } },
        .listeners = &[_]config.types.Listener{minimalListener(53574)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };

    try std.testing.expectError(error.InvalidLogRotateConfig, config.validator.validate(&cfg, allocator));
}

test "config.validator: log level must be supported" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .global = .{ .log = .{ .level = "not-a-level" } },
        .listeners = &[_]config.types.Listener{minimalListener(53574)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };

    try std.testing.expectError(error.InvalidLogLevel, config.validator.validate(&cfg, allocator));

    const cfg_err_alias = config.types.Config{
        .global = .{ .log = .{ .level = "err" } },
        .listeners = &[_]config.types.Listener{minimalListener(53574)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };
    try std.testing.expectError(error.InvalidLogLevel, config.validator.validate(&cfg_err_alias, allocator));
}

test "config.validator: log rotate max_size and max_files must be positive" {
    const allocator = std.testing.allocator;

    {
        const cfg = config.types.Config{
            .global = .{ .log = .{ .level = "info", .output = "dns.log", .rotate = .{ .max_size = 0 } } },
            .listeners = &[_]config.types.Listener{minimalListener(53575)},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };

        try std.testing.expectError(error.InvalidLogRotateMaxSize, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .global = .{ .log = .{ .level = "info", .output = "dns.log", .rotate = .{ .daily = true, .max_files = 0 } } },
            .listeners = &[_]config.types.Listener{minimalListener(53576)},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        };

        try std.testing.expectError(error.InvalidLogRotateMaxFiles, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: listener address must be IP literal" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{.{ .name = "l1", .protocol = "udp", .address = "localhost", .port = 53577, .tls = null }},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };

    try std.testing.expectError(error.InvalidListenerAddress, config.validator.validate(&cfg, allocator));
}

test "config.validator: upstream group requires at least two members" {
    const allocator = std.testing.allocator;

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{minimalListener(53578)},
            .upstreams = &[_]config.types.Upstream{upstreamGroup("g1", &.{}, "failover")},
        };

        try std.testing.expectError(error.InvalidGroupMembers, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{minimalListener(53578)},
            .upstreams = &[_]config.types.Upstream{
                upstreamServer("u1", "127.0.0.1", 53),
                upstreamGroup("g1", &[_][]const u8{"u1"}, "failover"),
            },
        };

        try std.testing.expectError(error.InvalidGroupMembers, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: upstream group rejects duplicate members" {
    const allocator = std.testing.allocator;
    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53578)},
        .upstreams = &[_]config.types.Upstream{
            upstreamServer("u1", "127.0.0.1", 53),
            upstreamGroup("g1", &[_][]const u8{ "u1", "u1" }, "failover"),
        },
    };

    try std.testing.expectError(error.InvalidGroupMembers, config.validator.validate(&cfg, allocator));
}

test "config.validator: wildcard addresses conflict with specific binds" {
    const allocator = std.testing.allocator;
    const listeners = [_]config.types.Listener{
        .{ .name = "all", .protocol = "udp", .address = "0.0.0.0", .port = 53579 },
        .{ .name = "local", .protocol = "udp", .address = "127.0.0.1", .port = 53579 },
    };
    const cfg = config.types.Config{
        .listeners = &listeners,
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };

    try std.testing.expectError(error.ListenerBindConflict, config.validator.validate(&cfg, allocator));

    const dual_stack_listeners = [_]config.types.Listener{
        .{ .name = "all-v6", .protocol = "tcp", .address = "::", .port = 53579 },
        .{ .name = "local-v4", .protocol = "tcp", .address = "127.0.0.1", .port = 53579 },
    };
    const dual_stack_cfg = config.types.Config{
        .listeners = &dual_stack_listeners,
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };
    try std.testing.expectError(error.ListenerBindConflict, config.validator.validate(&dual_stack_cfg, allocator));
}

test "config.validator: metrics wildcard overlap conflicts with TCP listener" {
    const allocator = std.testing.allocator;
    const cfg = config.types.Config{
        .global = .{ .metrics = .{ .address = "127.0.0.1", .port = 53580 } },
        .listeners = &[_]config.types.Listener{.{ .name = "all", .protocol = "tcp", .address = "0.0.0.0", .port = 53580 }},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
    };

    try std.testing.expectError(error.MetricsListenerBindConflict, config.validator.validate(&cfg, allocator));
}

test "config.validator: upstream group cannot reference itself" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53579)},
        .upstreams = &[_]config.types.Upstream{
            upstreamServer("u1", "127.0.0.1", 53),
            upstreamGroup("g1", &[_][]const u8{ "u1", "g1" }, "failover"),
        },
    };

    try std.testing.expectError(error.InvalidReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: upstream group members cannot reference another group" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53580)},
        .upstreams = &[_]config.types.Upstream{
            upstreamServer("u1", "127.0.0.1", 53),
            upstreamGroup("g1", &[_][]const u8{ "u1", "g2" }, "failover"),
            upstreamServer("u2", "127.0.0.2", 53),
            upstreamGroup("g2", &[_][]const u8{ "u1", "u2" }, "failover"),
        },
    };

    try std.testing.expectError(error.InvalidReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: upstream group strategy must be supported" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53581)},
        .upstreams = &[_]config.types.Upstream{
            upstreamServer("u1", "127.0.0.1", 53),
            upstreamServer("u2", "127.0.0.2", 53),
            upstreamGroup("g1", &[_][]const u8{ "u1", "u2" }, "not-a-strategy"),
        },
    };

    try std.testing.expectError(error.InvalidStrategy, config.validator.validate(&cfg, allocator));
}

test "config.validator: default upstream may reference group" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53582)},
        .upstreams = &[_]config.types.Upstream{
            upstreamServer("u1", "127.0.0.1", 53),
            upstreamServer("u2", "127.0.0.2", 53),
            upstreamGroup("g1", &[_][]const u8{ "u1", "u2" }, "failover"),
        },
        .default_upstream = "g1",
        .bootstrap_upstream = "u1",
    };

    try config.validator.validate(&cfg, allocator);
}

test "config.validator: explicit default and bootstrap upstream references are checked" {
    const allocator = std.testing.allocator;

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{minimalListener(53583)},
            .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
            .default_upstream = "missing",
        };
        try std.testing.expectError(error.UpstreamNotFound, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{minimalListener(53584)},
            .upstreams = &[_]config.types.Upstream{
                upstreamServer("u1", "127.0.0.1", 53),
                upstreamServer("u2", "127.0.0.2", 53),
                upstreamGroup("g1", &[_][]const u8{ "u1", "u2" }, "failover"),
            },
            .bootstrap_upstream = "g1",
        };
        try std.testing.expectError(error.InvalidBootstrapUpstream, config.validator.validate(&cfg, allocator));
    }

    {
        const cfg = config.types.Config{
            .listeners = &[_]config.types.Listener{minimalListener(53585)},
            .upstreams = &[_]config.types.Upstream{
                upstreamServer("u1", "127.0.0.1", 53),
                proxiedUpstreamServer("proxied", "127.0.0.2", 53),
            },
            .bootstrap_upstream = "proxied",
        };
        try std.testing.expectError(error.InvalidBootstrapUpstream, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: independent dynamic listener ports do not conflict" {
    for ([_][]const u8{ "127.0.0.1", "0.0.0.0", "::1" }) |address| {
        const cfg: config.types.Config = .{
            .listeners = &.{
                .{ .name = "first", .protocol = "udp", .address = address, .port = 0 },
                .{ .name = "second", .protocol = "udp", .address = address, .port = 0 },
            },
            .upstreams = &.{upstreamServer("u1", "127.0.0.1", 53)},
        };
        try config.validator.validate(&cfg, std.testing.allocator);
    }
}

test "cache bounds RR TTLs separately from internal timers" {
    var cfg = config.types.Config{
        .global = .{ .cache = .{ .max_size = 1, .max_ttl = 0, .stale_ttl = std.math.maxInt(u32) } },
        .listeners = &.{minimalListener(53572)},
        .upstreams = &.{upstreamServer("u1", "127.0.0.1", 53)},
    };
    inline for (.{ "min_ttl", "max_ttl", "negative_max_ttl", "stale_reply_ttl" }) |field| {
        @field(cfg.global.?.cache.?, field) = 0x80000000;
        try std.testing.expectError(error.InvalidCacheTtlRange, config.validator.validate(&cfg, std.testing.allocator));
        @field(cfg.global.?.cache.?, field) = 0x7fffffff;
        try config.validator.validate(&cfg, std.testing.allocator);
    }
}
