// App cache runtime tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const cache_runtime = ti.app.cache_runtime;
const config = @import("wizdns").config;

test "app.cache_runtime: refresh concurrency follows configured caches" {
    var empty = try cache_runtime.CacheRuntime.init(std.testing.allocator, .{ .cache = .{ .refresh_concurrency = 5 } }, null);
    defer empty.deinit();
    try std.testing.expect(empty.packet == null);
    try std.testing.expect(empty.response == null);

    try std.testing.expectEqual(0, empty.refresh_concurrency);

    var single = try cache_runtime.CacheRuntime.init(std.testing.allocator, .{ .cache = .{ .response = .{ .max_entries = 16 } } }, null);
    defer single.deinit();
    try std.testing.expectEqual(2, single.refresh_concurrency);

    const global = config.types.Global{ .cache = .{
        .refresh_concurrency = 3,
        .packet = .{ .max_entries = 16 },
        .response = .{ .max_size = 1 },
    } };
    var configured = try cache_runtime.CacheRuntime.init(std.testing.allocator, global, null);
    defer configured.deinit();
    try std.testing.expectEqual(3, configured.refresh_concurrency);
    try std.testing.expect(configured.packet != null);
    try std.testing.expect(configured.response != null);
}

test "cache startup releases packet storage when response initialization fails" {
    const global = config.types.Global{ .cache = .{
        .packet = .{ .max_entries = 16 },
        .response = .{ .max_entries = 0 },
    } };
    try std.testing.expectError(error.InvalidCacheSize, cache_runtime.CacheRuntime.init(std.testing.allocator, global, null));
}
