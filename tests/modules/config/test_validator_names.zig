// Config identity-name validation tests.

const std = @import("std");
const config = @import("wizdns").config;

const listener = config.types.Listener{ .name = "listener", .protocol = "udp", .address = "127.0.0.1", .port = 5353 };
const upstream = config.types.Upstream{ .server = .{ .name = "upstream", .address = "127.0.0.1", .protocol = "udp", .port = 53 } };

test "config.validator: runtime identity names cannot be empty" {
    const allocator = std.testing.allocator;

    {
        const empty_listener = config.types.Listener{ .name = "", .protocol = "udp", .address = "127.0.0.1", .port = 5353 };
        const cfg = config.types.Config{ .listeners = &.{empty_listener}, .upstreams = &.{upstream} };
        try std.testing.expectError(error.EmptyListenerName, config.validator.validate(&cfg, allocator));
    }
    {
        const empty_upstream = config.types.Upstream{ .server = .{ .name = "", .address = "127.0.0.1", .protocol = "udp", .port = 53 } };
        const cfg = config.types.Config{ .listeners = &.{listener}, .upstreams = &.{empty_upstream} };
        try std.testing.expectError(error.EmptyUpstreamName, config.validator.validate(&cfg, allocator));
    }
    {
        const servers = [_]config.types.Upstream{
            upstream,
            .{ .server = .{ .name = "upstream-2", .address = "127.0.0.2", .protocol = "udp", .port = 53 } },
            .{ .group = .{ .name = "", .members = &.{ "upstream", "upstream-2" }, .strategy = "failover" } },
        };
        const cfg = config.types.Config{ .listeners = &.{listener}, .upstreams = &servers };
        try std.testing.expectError(error.EmptyUpstreamName, config.validator.validate(&cfg, allocator));
    }
    {
        const resource = config.types.ResourceConfig{
            .name = "",
            .type = .@"inline",
            .format = .domain_list,
            .source = .{ .@"inline" = .{ .data = &.{"example.com"} } },
        };
        const cfg = config.types.Config{ .listeners = &.{listener}, .upstreams = &.{upstream}, .resources = &.{resource} };
        try std.testing.expectError(error.EmptyResourceName, config.validator.validate(&cfg, allocator));
    }
    {
        const rule = config.types.Rule{ .name = "", .request = &.{.{
            .match = .{ .qname = .{ .full = &.{"example.com"} } },
            .actions = &.{.{ .reject = .{ .rcode = "3" } }},
        }} };
        const cfg = config.types.Config{ .listeners = &.{listener}, .upstreams = &.{upstream}, .rules = &.{rule} };
        try std.testing.expectError(error.EmptyRuleName, config.validator.validate(&cfg, allocator));
    }
}
