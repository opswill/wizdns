// Config validator resources tests.

const std = @import("std");
const config = @import("wizdns").config;

const listener = config.types.Listener{ .name = "local", .protocol = "udp", .address = "127.0.0.1", .port = 5353 };
const upstream = config.types.Upstream{ .server = .{ .name = "upstream", .address = "127.0.0.1", .protocol = "udp", .port = 53 } };

fn validateResource(resource: config.types.ResourceConfig) !void {
    const cfg = config.types.Config{
        .listeners = &.{listener},
        .upstreams = &.{upstream},
        .resources = &.{resource},
    };
    return config.validator.validate(&cfg, std.testing.allocator);
}

test "config.validator: resource durations fail before runtime" {
    for ([_][]const u8{ "soon", "-1s", "0", "01m" }) |interval| {
        try std.testing.expectError(error.InvalidResourceInterval, validateResource(.{
            .name = "local-list",
            .type = .local,
            .format = .domain_list,
            .source = .{ .local = .{ .path = "domains.txt", .auto_reload = true, .watch_interval = interval } },
        }));
    }
    var remote = config.types.ResourceConfig{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "https://example.com/list" } },
    };
    for ([_][]const u8{ "daily", "9223372036854775807d", "0s", "01m", "" }) |interval| {
        remote.source.remote.update_interval = interval;
        try std.testing.expectError(error.InvalidResourceInterval, validateResource(remote));
    }
    remote.source.remote.update_interval = "0";
    try validateResource(remote);
    for ([_][]const u8{ "1h", "0s", "01s", "", "18446744073709552s" }) |timeout| {
        remote.source.remote.timeout = timeout;
        try std.testing.expectError(error.InvalidResourceTimeout, validateResource(remote));
    }
}

test "config.validator: remote resource rejects unsupported url scheme" {
    try std.testing.expectError(error.InvalidResourceUrl, validateResource(.{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "ftp://example.com/list" } },
    }));
    try std.testing.expectError(error.InvalidResourceUrl, validateResource(.{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "https:/list" } },
    }));
}
