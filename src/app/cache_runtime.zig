// src/app/cache_runtime.zig - cache service lifecycle wiring

const std = @import("std");
const limits = @import("../runtime/limits.zig");
const config = @import("../config/mod.zig");
const cache = @import("../cache/mod.zig");
const logger = @import("../observability/logger.zig");
const metrics = @import("../observability/metrics.zig");

const PacketStore = cache.packet_store.PacketStore;
const SCOPE = "app.cache_runtime";

pub const CacheRuntime = struct {
    refresh_concurrency: usize = 0,
    store: ?*PacketStore = null,
    metrics_collector: ?*metrics.MetricsCollector = null,

    pub fn init(
        allocator: std.mem.Allocator,
        global_cfg: ?config.types.Global,
        metrics_collector: ?*metrics.MetricsCollector,
    ) !CacheRuntime {
        var runtime: CacheRuntime = .{ .metrics_collector = metrics_collector };
        const cfg = if (global_cfg) |global| global.cache else null;
        if (cfg) |c| {
            runtime.store = try PacketStore.init(allocator, .{
                .max_entries = c.max_entries,
                .max_bytes = try config.types.cacheSizeLimitBytes(c.max_size),
                .max_entry_size = c.max_entry_size,
                .min_ttl = c.min_ttl,
                .max_ttl = c.max_ttl,
                .negative_max_ttl = c.negative_max_ttl,
                .stale_ttl = c.stale_ttl,
                .stale_reply_ttl = c.stale_reply_ttl,
                .prefetch_threshold = c.prefetch_threshold,
                .refresh_timeout_ms = c.refresh_timeout_ms,
            });
            if (c.stale_ttl != null or c.prefetch_threshold != null)
                runtime.refresh_concurrency = c.refresh_concurrency orelse limits.DEFAULT_REFRESH_CONCURRENCY;
        }
        if (metrics_collector) |collector| collector.attachCache(runtime.store);
        return runtime;
    }

    pub fn deinit(self: *CacheRuntime) void {
        if (self.metrics_collector) |collector| collector.detachCache();
        if (self.store) |store| {
            const stats = store.stats();
            logger.info(SCOPE, "DNS cache: hits={d} misses={d} hit_rate={d:.2}% entries={d} total_bytes={d}", .{
                stats.hits, stats.misses, stats.hitRate() * 100, stats.entries, stats.total_bytes,
            });
            store.deinit();
            self.store = null;
        }
    }
};
