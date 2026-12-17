// Formats Packet Cache and Response Cache JSON metrics.

const metrics = @import("metrics.zig");
const json_writer = @import("metrics_json_writer.zig");

pub fn writeCacheJson(snapshot: metrics.MetricsSnapshot, writer: anytype) !void {
    try writer.writeAll(",\"cache\":{");
    var wrote = false;
    if (snapshot.cache_packet) |cache| {
        try writeOne(writer, "packet", cache);
        wrote = true;
    }
    if (snapshot.cache_response) |cache| {
        if (wrote) try writer.writeAll(",");
        try writeOne(writer, "response", cache);
    }
    try writer.writeAll("}");
}

fn writeOne(writer: anytype, name: []const u8, cache: anytype) !void {
    var hit_rate_buf: [16]u8 = undefined;
    try writer.print("\"{s}\":{{\"hits\":{d},\"misses\":{d},\"policy_invalid_misses\":{d},\"expired_misses\":{d},\"stale_hits\":{d},\"prefetch_hits\":{d},\"uncacheable\":{d},\"evictions\":{d},\"entries\":{d},\"bytes\":{d},\"memory_mb\":{d:.3},\"hit_rate\":", .{
        name,
        cache.hits,
        cache.misses,
        cache.policy_invalid_misses,
        cache.expired_misses,
        cache.stale_hits,
        cache.prefetch_hits,
        cache.uncacheable,
        cache.evictions,
        cache.entries,
        cache.total_bytes,
        json_writer.bytesToMiB(cache.total_bytes),
    });
    try json_writer.writeJsonString(writer, try json_writer.formatPercentCompact(&hit_rate_buf, cache.hitRate()));
    try writer.writeAll("}");
}
