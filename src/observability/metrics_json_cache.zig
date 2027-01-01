// Formats DNS cache metrics.

const metrics = @import("metrics.zig");
const json_writer = @import("metrics_json_writer.zig");

pub fn writeCacheJson(snapshot: metrics.MetricsSnapshot, writer: anytype) !void {
    const cache = snapshot.cache orelse return;
    var hit_rate_buf: [16]u8 = undefined;
    try writer.print(",\"cache\":{{\"hits\":{d},\"misses\":{d},\"policy_invalid_misses\":{d},\"expired_misses\":{d},\"stale_hits\":{d},\"prefetch_hits\":{d},\"uncacheable\":{d},\"evictions\":{d},\"entries\":{d},\"bytes\":{d},\"bypasses\":{d},\"allocation_failures\":{d},\"memory_mb\":{d:.3},\"hit_rate\":", .{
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
        cache.bypasses,
        cache.allocation_failures,
        json_writer.bytesToMiB(cache.total_bytes),
    });
    try json_writer.writeJsonString(writer, try json_writer.formatPercentCompact(&hit_rate_buf, cache.hitRate()));
    try writer.writeAll("}");
}
