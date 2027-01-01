// App cache runtime tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const cache_runtime = ti.app.cache_runtime;
const config = @import("wizdns").config;

test "app.cache_runtime: refresh requires stale serving or prefetch" {
    var empty = try cache_runtime.CacheRuntime.init(std.testing.allocator, null, null);
    defer empty.deinit();
    try std.testing.expect(empty.store == null);

    try std.testing.expectEqual(0, empty.refresh_concurrency);

    var single = try cache_runtime.CacheRuntime.init(std.testing.allocator, .{ .cache = .{ .max_entries = 16 } }, null);
    defer single.deinit();
    try std.testing.expectEqual(0, single.refresh_concurrency);

    const global = config.types.Global{ .cache = .{
        .refresh_concurrency = 3,
        .max_entries = 16,
        .max_size = 1,
        .prefetch_threshold = 0.1,
    } };
    var configured = try cache_runtime.CacheRuntime.init(std.testing.allocator, global, null);
    defer configured.deinit();
    try std.testing.expectEqual(3, configured.refresh_concurrency);
    try std.testing.expect(configured.store != null);
}

test "cache initialization rejects invalid capacity" {
    const global = config.types.Global{ .cache = .{
        .max_entries = 0,
    } };
    try std.testing.expectError(error.InvalidCacheSize, cache_runtime.CacheRuntime.init(std.testing.allocator, global, null));
}
