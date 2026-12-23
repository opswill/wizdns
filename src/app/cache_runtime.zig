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
    packet: ?*cache.PacketCache = null,
    response: ?*cache.ResponseCache = null,
    metrics_collector: ?*metrics.MetricsCollector = null,

    pub fn init(
        allocator: std.mem.Allocator,
        global_cfg: ?config.types.Global,
        metrics_collector: ?*metrics.MetricsCollector,
    ) !CacheRuntime {
        var runtime: CacheRuntime = .{ .metrics_collector = metrics_collector };
        errdefer runtime.deinit();

        const cache_cfg = if (global_cfg) |g| g.cache else null;
        if (cache_cfg) |cfg| {
            if (cfg.packet) |packet| runtime.packet = try initCache(allocator, "Packet", packet);
            if (cfg.response) |response| runtime.response = try initCache(allocator, "Response", response);
            if (runtime.packet != null or runtime.response != null) {
                runtime.refresh_concurrency = cfg.refresh_concurrency orelse limits.DEFAULT_REFRESH_CONCURRENCY;
            }
        }

        if (metrics_collector) |collector| {
            collector.attachCaches(runtime.packet, runtime.response);
        }

        return runtime;
    }

    pub fn deinit(self: *CacheRuntime) void {
        if (self.metrics_collector) |collector| {
            collector.attachCaches(null, null);
            self.metrics_collector = null;
        }
        deinitCache("Packet", &self.packet);
        deinitCache("Response", &self.response);
    }
};

fn deinitCache(comptime name: []const u8, slot: *?*PacketStore) void {
    const store = slot.* orelse return;
    const stats = store.stats();
    logger.info(SCOPE, name ++ " Cache 统计: hits={d} misses={d} hit_rate={d:.2}% entries={d} total_bytes={d}", .{
        stats.hits,
        stats.misses,
        stats.hitRate() * 100,
        stats.entries,
        stats.total_bytes,
    });
    store.deinit();
    slot.* = null;
}

fn initCache(allocator: std.mem.Allocator, comptime name: []const u8, cfg: anytype) !*PacketStore {
    const max_bytes = try config.types.cacheSizeLimitBytes(cfg.max_size);
    logger.info(SCOPE, "初始化 " ++ name ++ " Cache: max_entries={?d} max_bytes={?d}", .{ cfg.max_entries, max_bytes });
    return PacketStore.init(allocator, .{
        .max_entries = cfg.max_entries,
        .max_bytes = max_bytes,
        .max_entry_size = cfg.max_entry_size,
        .min_ttl = cfg.min_ttl,
        .max_ttl = cfg.max_ttl,
        .negative_max_ttl = cfg.negative_max_ttl,
        .stale_ttl = cfg.stale_ttl,
        .stale_reply_ttl = cfg.stale_reply_ttl,
        .prefetch_threshold = cfg.prefetch_threshold,
        .refresh_timeout_ms = cfg.refresh_timeout_ms,
    });
}
