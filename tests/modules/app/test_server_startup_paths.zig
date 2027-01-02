// App server startup paths tests.

const std = @import("std");
const ti = @import("wizdns").internals;
const tmpdir = @import("../../support/core/tmpdir.zig");

const server = ti.app.server;
const metrics_registry = @import("wizdns").observability.metrics_registry;
const compat_fs = @import("wizdns").platform.compat.fs;

fn writeConfig(tmp: *tmpdir.Tmp, config_json: []const u8) ![]u8 {
    try tmpdir.writeFile(tmp.dir(), "config.json", config_json);
    return tmp.pathAlloc(std.testing.allocator, "config.json");
}

test "integration.server: resource load failure rolls back initialized resources" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const allocator = std.testing.allocator;
    const missing_path = try tmp.pathAlloc(allocator, "missing-domains.txt");
    defer allocator.free(missing_path);
    const path_json = try std.json.Stringify.valueAlloc(allocator, missing_path, .{});
    defer allocator.free(path_json);
    const cfg = try allocator.print(
        \\{{
        \\  "global": {{ "metrics": {{ "address": "127.0.0.1", "port": 19153 }} }},
        \\  "listeners": [{{ "name": "udp", "protocol": "udp", "address": "127.0.0.1", "port": 0 }}],
        \\  "upstreams": [{{ "server": {{ "name": "local", "protocol": "udp", "address": "127.0.0.1", "port": 53 }} }}],
        \\  "resources": [
        \\    {{ "name": "ready", "type": "inline", "format": "domain_list", "source": {{ "data": ["example.test"] }} }},
        \\    {{ "name": "missing", "type": "local", "format": "domain_list", "source": {{ "path": {s} }} }}
        \\  ]
        \\}}
    , .{path_json});
    defer allocator.free(cfg);
    const config_path = try writeConfig(&tmp, cfg);
    defer allocator.free(config_path);
    try std.testing.expectError(error.FileNotFound, server.start(std.testing.io, allocator, config_path));
    try std.testing.expect(metrics_registry.metricsCollector() == null);
}

test "integration.server: validator failure happens before logger file init" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const log_path = try tmp.pathAlloc(std.testing.allocator, "startup.log");
    defer std.testing.allocator.free(log_path);
    const log_path_json = try std.json.Stringify.valueAlloc(std.testing.allocator, log_path, .{});
    defer std.testing.allocator.free(log_path_json);

    const cfg = try std.testing.allocator.print(
        \\{{
        \\  "global": {{
        \\    "log": {{
        \\      "level": "info",
        \\      "output": {s},
        \\      "rotate": {{ "max_size": 0, "max_files": 1 }}
        \\    }}
        \\  }},
        \\  "listeners": [
        \\    {{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": 15353 }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "u1", "protocol": "udp", "address": "127.0.0.1", "port": 53 }} }}
        \\  ],
        \\  "rules": []
        \\}}
    ,
        .{log_path_json},
    );
    defer std.testing.allocator.free(cfg);

    const config_path = try writeConfig(&tmp, cfg);
    defer std.testing.allocator.free(config_path);

    try std.testing.expectError(error.InvalidLogRotateMaxSize, server.start(std.testing.io, std.testing.allocator, config_path));
    try std.testing.expect(metrics_registry.metricsCollector() == null);
    try std.testing.expectError(error.FileNotFound, compat_fs.openFile(std.testing.io, log_path, .{}));
}

test "integration.server: all-proxied upstreams fail before runtime and logger initialization" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const log_path = try tmp.pathAlloc(std.testing.allocator, "startup.log");
    defer std.testing.allocator.free(log_path);
    const log_path_json = try std.json.Stringify.valueAlloc(std.testing.allocator, log_path, .{});
    defer std.testing.allocator.free(log_path_json);

    const cfg = try std.testing.allocator.print(
        \\{{
        \\  "global": {{
        \\    "log": {{ "level": "error", "output": {s} }},
        \\    "metrics": {{ "address": "127.0.0.1", "port": 19153 }}
        \\  }},
        \\  "listeners": [
        \\    {{ "name": "udp-main", "protocol": "udp", "address": "127.0.0.1", "port": 0 }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "proxied-a", "protocol": "udp", "address": "8.8.8.8", "port": 53, "proxy": {{ "address": "127.0.0.1", "port": 1080 }} }} }},
        \\    {{ "server": {{ "name": "proxied-b", "protocol": "tcp", "address": "1.1.1.1", "port": 53, "proxy": {{ "address": "127.0.0.1", "port": 1080 }} }} }}
        \\  ],
        \\  "rules": []
        \\}}
    ,
        .{log_path_json},
    );
    defer std.testing.allocator.free(cfg);

    const config_path = try writeConfig(&tmp, cfg);
    defer std.testing.allocator.free(config_path);

    try std.testing.expect(metrics_registry.metricsCollector() == null);
    try std.testing.expectError(error.NoDirectServerUpstream, server.start(std.testing.io, std.testing.allocator, config_path));
    try std.testing.expect(metrics_registry.metricsCollector() == null);
    try std.testing.expectError(error.FileNotFound, compat_fs.openFile(std.testing.io, log_path, .{}));
}

test "integration.server: bootstrap selection skips proxied servers" {
    var upstreams = [_]@import("wizdns").config.types.Upstream{
        .{ .server = .{
            .name = "proxied-first",
            .protocol = "udp",
            .address = "8.8.8.8",
            .port = 53,
            .proxy = .{ .address = "127.0.0.1", .port = 1080 },
        } },
        .{ .server = .{
            .name = "bootstrap-direct",
            .protocol = "udp",
            .address = "127.0.0.1",
            .port = 53,
        } },
        .{ .server = .{
            .name = "direct-second",
            .protocol = "udp",
            .address = "127.0.0.1",
            .port = 5353,
        } },
    };
    const cfg = @import("wizdns").config.types.Config{
        .listeners = &.{},
        .upstreams = upstreams[0..],
        .rules = &.{},
        .global = null,
        .resources = &.{},
    };

    try std.testing.expectEqual(@as(?usize, 1), ti.app.upstream_factory.findFirstDirectServerIndex(&cfg));
    try std.testing.expectEqual(@as(?usize, 1), ti.app.upstream_factory.findDirectServerIndexByName(&cfg, "bootstrap-direct"));
    try std.testing.expectEqual(@as(?usize, null), ti.app.upstream_factory.findDirectServerIndexByName(&cfg, "proxied-first"));
}

test "metrics allocation failure rolls back upstream registration" {
    const wizdns = @import("wizdns");
    const allocator = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(allocator, .{});
    const collector = try wizdns.observability.metrics.MetricsCollector.init(std.testing.io, failing.allocator(), &.{}, &.{}, &.{});
    defer collector.deinit();
    failing.fail_index = failing.alloc_index;

    var map = std.StringHashMap(wizdns.upstream.Upstream).init(allocator);
    defer map.deinit();
    var stop: ti.runtime.stop_source.Source = .{};
    defer stop.deinit();
    const factory = ti.app.upstream_factory;
    const local = try factory.initServerUpstream(std.testing.io, allocator, "local", "udp", "127.0.0.1", 53, null, null, null, 1, null, &stop);
    const group = try allocator.create(wizdns.upstream.Group);
    const members = [_]wizdns.upstream.Upstream{ .{ .server = local }, .{ .server = local } };
    group.* = try wizdns.upstream.Group.init(std.testing.io, "group", allocator, &members, .round_robin);
    try std.testing.expectError(error.OutOfMemory, factory.registerOwned(&map, .{ .group = group }, collector));
    try std.testing.expectEqual(0, map.count());

    try std.testing.expectError(error.OutOfMemory, factory.registerOwned(&map, .{ .server = local }, collector));
    try std.testing.expectEqual(0, map.count());
}
