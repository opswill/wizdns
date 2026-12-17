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
    try std.testing.expectError(error.InvalidResourceInterval, validateResource(.{
        .name = "local-list",
        .type = .local,
        .format = .domain_list,
        .source = .{ .local = .{ .path = "domains.txt", .auto_reload = true, .watch_interval = "soon" } },
    }));
    try std.testing.expectError(error.InvalidResourceInterval, validateResource(.{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "https://example.com/list", .update_interval = "daily" } },
    }));
    try std.testing.expectError(error.InvalidResourceTimeout, validateResource(.{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "https://example.com/list", .timeout = "1h" } },
    }));
    try std.testing.expectError(error.InvalidResourceInterval, validateResource(.{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "https://example.com/list", .update_interval = "9223372036854775807d" } },
    }));
    try std.testing.expectError(error.InvalidResourceInterval, validateResource(.{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "https://example.com/list", .update_interval = "0s" } },
    }));
    try std.testing.expectError(error.InvalidResourceInterval, validateResource(.{
        .name = "local-list",
        .type = .local,
        .format = .domain_list,
        .source = .{ .local = .{ .path = "domains.txt", .auto_reload = true, .watch_interval = "-1s" } },
    }));
    try std.testing.expectError(error.InvalidResourceTimeout, validateResource(.{
        .name = "remote-list",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = "https://example.com/list", .timeout = "0s" } },
    }));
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
