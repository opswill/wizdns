// Configuration defaults, explicit limits and field validation.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

fn tmpConfigPath(allocator: std.mem.Allocator, t: *tmpdir.Tmp) ![]u8 {
    return t.pathAlloc(allocator, "config.json");
}

test "config.loader: omitted rules/resources defaults to empty slices" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53540, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expect(parsed.value.global == null);
    try std.testing.expectEqual(@as(usize, 0), parsed.value.rules.len);
    try std.testing.expectEqual(@as(usize, 0), parsed.value.resources.len);
}

test "config.loader: empty GlobalCacheConfig keeps the cache disabled" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "global": {
        \\    "cache": {}
        \\  },
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53541, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    const g = parsed.value.global orelse return error.TestUnexpectedResult;
    try std.testing.expect(g.cache == null);
}

test "config.loader: cache object fields keep explicit capacity limits" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "global": {
        \\    "cache": {
        \\      "refresh_concurrency": 3,
        \\      "max_entries": 4096,
        \\      "max_size": 16
        \\    }
        \\  },
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53542, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    const cache = parsed.value.global.?.cache.?;
    try std.testing.expectEqual(@as(?usize, 4096), cache.max_entries);
    try std.testing.expectEqual(@as(usize, 65535), cache.max_entry_size);
    try std.testing.expectEqual(@as(u32, 0), cache.min_ttl);
    try std.testing.expectEqual(@as(u32, 86400), cache.max_ttl);
    try std.testing.expectEqual(@as(u32, 300), cache.negative_max_ttl);
    try std.testing.expect(cache.stale_ttl == null);
    try std.testing.expect(cache.prefetch_threshold == null);
    try std.testing.expectEqual(@as(u32, 100), cache.refresh_timeout_ms);
    try std.testing.expectEqual(@as(?u64, 16), cache.max_size);
    try std.testing.expectEqual(@as(?usize, 3), cache.refresh_concurrency);
}

test "config.loader: runtime limit fields parse" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "global": {
        \\    "cache": { "refresh_concurrency": 3, "max_entries": 128 }
        \\  },
        \\  "listeners": [
        \\    {
        \\      "name": "local",
        \\      "protocol": "udp",
        \\      "port": 53544,
        \\      "address": "127.0.0.1",
        \\      "worker_count": 2,
        \\      "query_concurrency": 512
        \\    }
        \\  ],
        \\  "upstreams": [
        \\    {
        \\      "server": {
        \\        "name": "u1",
        \\        "address": "127.0.0.1",
        \\        "protocol": "udp",
        \\        "port": 53,
        \\        "query_concurrency": 64
        \\      }
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    const cache_cfg = parsed.value.global.?.cache.?;
    try std.testing.expectEqual(@as(?usize, 3), cache_cfg.refresh_concurrency);
    try std.testing.expectEqual(@as(?usize, 2), parsed.value.listeners[0].worker_count);
    try std.testing.expectEqual(@as(?usize, 512), parsed.value.listeners[0].query_concurrency);
    try std.testing.expectEqual(@as(?usize, 64), parsed.value.upstreams[0].server.query_concurrency);
}

test "config.loader: listener tls defaults apply when tls is empty object" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    {
        \\      "name": "local",
        \\      "protocol": "dot",
        \\      "port": 853,
        \\      "address": "127.0.0.1",
        \\      "tls": {}
        \\    }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 1), parsed.value.listeners.len);
    const tls = parsed.value.listeners[0].tls orelse return error.TestUnexpectedResult;
    try std.testing.expect(tls.cert_file == null);
    try std.testing.expect(tls.key_file == null);
    try std.testing.expect(tls.min_version == null);
    try std.testing.expect(tls.alpn_protocols == null);
}

test "config.loader: upstream group rejects unknown fields" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53542, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    {
        \\      "group": {
        \\        "name": "g1",
        \\        "members": ["u1"],
        \\        "strategy": "random",
        \\        "unknown_field": 123
        \\      }
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.UnknownConfigField, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: listener rejects unknown fields" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53543, "address": "127.0.0.1", "unknown_field": true }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.UnknownConfigField, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: reject unknown cache fields and non-boolean forward.cache" {
    var t = tmpdir.Tmp.init();
    defer t.deinit();
    const path = try tmpConfigPath(std.testing.allocator, &t);
    defer std.testing.allocator.free(path);
    try tmpdir.writeFile(t.dir(), "config.json",
        \\{"global":{"cache":{"max_entries":128,"max_entry_sizes":4096}}}
    );
    try std.testing.expectError(error.UnknownConfigField, config.loader.load(std.testing.io, std.testing.allocator, path));
    try tmpdir.writeFile(t.dir(), "config.json",
        \\{"rules":[{"name":"r","request":[{"match":{"qname":{"full":["a.test"]}},"actions":[{"forward":{"upstream":"u","cache":0}}]}]}]}
    );
    try std.testing.expectError(error.InvalidForwardCacheType, config.loader.load(std.testing.io, std.testing.allocator, path));
}
