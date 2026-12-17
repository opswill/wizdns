// Regression tests for config validator strictness and JSON loader null/diagnostic handling.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

fn baseListener(protocol: []const u8, address: []const u8, port: u16) config.types.Listener {
    return .{ .name = "l1", .protocol = protocol, .address = address, .port = port };
}

fn baseUpstream() config.types.Upstream {
    return .{ .server = .{ .name = "u1", .protocol = "udp", .address = "127.0.0.1", .port = 53 } };
}

test "config.validator: rejects zero upstream/proxy ports, zero timeout, and tls on udp/tcp" {
    const allocator = std.testing.allocator;

    const bad_port = config.types.Config{
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{.{ .server = .{ .name = "u1", .protocol = "udp", .address = "127.0.0.1", .port = 0 } }},
    };
    try std.testing.expectError(error.InvalidUpstreamPort, config.validator.validate(&bad_port, allocator));

    const bad_timeout = config.types.Config{
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{.{ .server = .{ .name = "u1", .protocol = "udp", .address = "127.0.0.1", .port = 53, .timeout = 0 } }},
    };
    try std.testing.expectError(error.InvalidUpstreamTimeout, config.validator.validate(&bad_timeout, allocator));

    const bad_proxy_port = config.types.Config{
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{
            baseUpstream(),
            .{ .server = .{ .name = "u2", .protocol = "udp", .address = "1.1.1.1", .port = 53, .proxy = .{ .address = "127.0.0.1", .port = 0 } } },
        },
    };
    try std.testing.expectError(error.InvalidProxyPort, config.validator.validate(&bad_proxy_port, allocator));

    const tls_on_udp_listener = config.types.Config{
        .listeners = &.{.{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 5353, .tls = .{ .cert_file = "a.pem", .key_file = "b.pem" } }},
        .upstreams = &.{baseUpstream()},
    };
    try std.testing.expectError(error.UnexpectedTlsConfig, config.validator.validate(&tls_on_udp_listener, allocator));

    const tls_on_tcp_upstream = config.types.Config{
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{.{ .server = .{ .name = "u1", .protocol = "tcp", .address = "127.0.0.1", .port = 53, .tls = .{} } }},
    };
    try std.testing.expectError(error.InvalidUpstreamTlsConfig, config.validator.validate(&tls_on_tcp_upstream, allocator));
}

test "config.validator: rejects NaN prefetch_threshold, empty log output, and IPv4-mapped bind overlap" {
    const allocator = std.testing.allocator;

    const nan_prefetch = config.types.Config{
        .global = .{ .cache = .{ .response = .{ .max_entries = 128, .prefetch_threshold = std.math.nan(f64) } } },
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{baseUpstream()},
    };
    try std.testing.expectError(error.InvalidPrefetchThreshold, config.validator.validate(&nan_prefetch, allocator));

    const empty_log_output = config.types.Config{
        .global = .{ .log = .{ .level = "info", .output = "" } },
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{baseUpstream()},
    };
    try std.testing.expectError(error.InvalidLogOutput, config.validator.validate(&empty_log_output, allocator));

    const mapped_overlap = config.types.Config{
        .listeners = &.{
            .{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = 5353 },
            .{ .name = "l2", .protocol = "udp", .address = "::ffff:127.0.0.1", .port = 5353 },
        },
        .upstreams = &.{baseUpstream()},
    };
    try std.testing.expectError(error.ListenerBindConflict, config.validator.validate(&mapped_overlap, allocator));
}

test "config.validator: rejects invalid rule regex, invalid ECS CIDR, and incompatible resource formats" {
    const allocator = std.testing.allocator;

    const bad_regex_reqs = [_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .regex = &.{"[unclosed"} } },
        .actions = &.{.{ .reject = .{ .rcode = "NXDOMAIN" } }},
    }};
    const bad_regex_cfg = config.types.Config{
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{baseUpstream()},
        .rules = &.{.{ .name = "r-bad-regex", .request = &bad_regex_reqs }},
    };
    try std.testing.expectError(error.InvalidRegex, config.validator.validate(&bad_regex_cfg, allocator));

    const bad_ecs_reqs = [_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &.{"example.com"} } },
        .actions = &.{
            .{ .modify = .{ .set = .{ .edns = .{ .ecs = "not-a-cidr" } } } },
            .{ .forward = .{ .upstream = "u1" } },
        },
    }};
    const bad_ecs_cfg = config.types.Config{
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{baseUpstream()},
        .rules = &.{.{ .name = "r-bad-ecs", .request = &bad_ecs_reqs }},
    };
    try std.testing.expectError(error.InvalidEcsModify, config.validator.validate(&bad_ecs_cfg, allocator));

    const bad_reply_res_reqs = [_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &.{"example.com"} } },
        .actions = &.{.{ .reply = .{ .rcode = "NOERROR", .resource = "domains" } }},
    }};
    const bad_reply_res_cfg = config.types.Config{
        .listeners = &.{baseListener("udp", "127.0.0.1", 5353)},
        .upstreams = &.{baseUpstream()},
        .resources = &.{.{ .name = "domains", .type = .@"inline", .format = .domain_list, .source = .{ .@"inline" = .{ .data = &.{"example.com"} } } }},
        .rules = &.{.{ .name = "r-bad-reply", .request = &bad_reply_res_reqs }},
    };
    try std.testing.expectError(error.IncompatibleResourceFormat, config.validator.validate(&bad_reply_res_cfg, allocator));
}

test "config.loader: accepts JSON null for optional fields and rejects nested $schema" {
    const allocator = std.testing.allocator;
    var dir = tmpdir.Tmp.init();
    defer dir.deinit();

    const valid_json =
        \\{
        \\  "$schema": "./config.schema.json",
        \\  "global": null,
        \\  "default_upstream": null,
        \\  "bootstrap_upstream": null,
        \\  "resources": null,
        \\  "rules": null,
        \\  "listeners": [{ "name": "l1", "protocol": "udp", "address": "127.0.0.1", "port": 5353 }],
        \\  "upstreams": [{ "server": { "name": "u1", "protocol": "udp", "address": "127.0.0.1", "port": 53 } }]
        \\}
    ;
    try tmpdir.writeFile(dir.dir(), "nulls.json", valid_json);
    const valid_path = try dir.pathAlloc(allocator, "nulls.json");
    defer allocator.free(valid_path);

    var loaded = try config.loader.load(std.testing.io, allocator, valid_path);
    defer loaded.deinit();
    try config.validator.validate(&loaded.value, allocator);

    const nested_schema_json =
        \\{
        \\  "listeners": [{ "$schema": "ignored-now-rejected", "name": "l1", "protocol": "udp", "address": "127.0.0.1", "port": 5353 }],
        \\  "upstreams": [{ "server": { "name": "u1", "protocol": "udp", "address": "127.0.0.1", "port": 53 } }]
        \\}
    ;
    try tmpdir.writeFile(dir.dir(), "nested_schema.json", nested_schema_json);
    const bad_path = try dir.pathAlloc(allocator, "nested_schema.json");
    defer allocator.free(bad_path);

    try std.testing.expectError(error.UnknownConfigField, config.loader.load(std.testing.io, allocator, bad_path));
}
