// Upstream selection strategies and shared scoring state.
const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const latency_metrics = @import("resolver/metrics.zig");

pub const Strategy = enum {
    failover,
    round_robin,
    race,
    random,
    qname_hash,
    adaptive_score,
    least_inflight,

    pub fn fromString(str: []const u8) !Strategy {
        return std.meta.stringToEnum(Strategy, str) orelse error.InvalidStrategy;
    }
};

pub const Context = union(Strategy) {
    failover: void,
    round_robin: RoundRobinContext,
    race: RaceContext,
    random: void,
    qname_hash: void,
    adaptive_score: AdaptiveScoreContext,
    least_inflight: LeastInflightContext,
};

pub const RoundRobinContext = struct {
    current: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

pub const RaceContext = struct {
    next_start_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn nextStartIndex(self: *RaceContext, member_count: usize) usize {
        return self.next_start_index.fetchAdd(1, .monotonic) % member_count;
    }
};

/// Cache-line padded counter preventing false sharing across member upstreams.
pub const InflightCounter = struct {
    value: std.atomic.Value(u32) align(64) = std.atomic.Value(u32).init(0),
};

/// Tracks per-member inflight request counts for the `least_inflight` strategy.
pub const LeastInflightContext = struct {
    active_requests: []InflightCounter,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, member_count: usize) !LeastInflightContext {
        const counters = try allocator.alloc(InflightCounter, member_count);
        for (counters) |*counter| {
            counter.* = .{};
        }

        return .{
            .active_requests = counters,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *LeastInflightContext) void {
        self.allocator.free(self.active_requests);
    }
};

/// Tracks per-member EWMA latency and penalty scores for `adaptive_score`.
pub const AdaptiveScoreContext = struct {
    stats: []UpstreamStats,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, member_count: usize) !AdaptiveScoreContext {
        const stats = try allocator.alloc(UpstreamStats, member_count);
        for (stats) |*stat| {
            stat.* = UpstreamStats.init();
        }
        return .{
            .stats = stats,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *AdaptiveScoreContext) void {
        self.allocator.free(self.stats);
    }
};

/// Per-member scoring state aligned to one 64-byte cache line to avoid cross-member false sharing.
pub const UpstreamStats = struct {
    total_queries: compat_atomic.Value(u64) align(64),
    successful_queries: compat_atomic.Value(u64),
    total_penalty_ms: compat_atomic.Value(u64),
    /// Encoded as ms * 1024 + 1; zero means uninitialized, including a real zero sample.
    ewma_latency_x1024: compat_atomic.Value(u64),

    pub fn init() UpstreamStats {
        return .{
            .total_queries = compat_atomic.Value(u64).init(0),
            .successful_queries = compat_atomic.Value(u64).init(0),
            .total_penalty_ms = compat_atomic.Value(u64).init(0),
            .ewma_latency_x1024 = compat_atomic.Value(u64).init(1000 * 1024 + 1),
        };
    }

    pub fn record(self: *UpstreamStats, duration_ns: u64, success: bool) void {
        _ = self.total_queries.fetchAdd(1, .acq_rel);
        if (success) {
            _ = self.successful_queries.fetchAdd(1, .acq_rel);
            latency_metrics.updateEwmaLatency(&self.ewma_latency_x1024, duration_ns);
            latency_metrics.decayPenalty(&self.total_penalty_ms);
            return;
        }
        const avg_ms = (self.ewma_latency_x1024.load(.acquire) -| 1) / 1024;
        _ = self.total_penalty_ms.fetchAdd(@max(duration_ns / std.time.ns_per_ms, avg_ms * 2), .acq_rel);
    }

    pub fn averageLatencyMs(self: *const UpstreamStats) f64 {
        return @as(f64, @floatFromInt((self.ewma_latency_x1024.load(.acquire) -| 1))) / 1024.0;
    }

    pub fn getScore(self: *const UpstreamStats) u64 {
        const total = self.total_queries.load(.acquire);
        if (total == 0) return 1000 * 1024;

        const success = self.successful_queries.load(.acquire);
        const ewma = self.ewma_latency_x1024.load(.acquire) -| 1;
        const total_penalty = self.total_penalty_ms.load(.acquire);
        const success_den = @max(@as(u64, 1), success);
        return @intCast(@min(std.math.maxInt(u64), @as(u128, ewma) + @divCeil(@as(u128, total_penalty) * 1024, success_den)));
    }
};

/// Case-insensitive QNAME hash (ignoring a single trailing dot) for `qname_hash`.
pub fn hashDomain(domain: []const u8) u64 {
    var hasher = std.hash.Wyhash.init(0);
    const dns_name = @import("../wire/dns/name.zig");
    var normalized_buf: [dns_name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const end = if (domain.len > 1) dns_name.withoutTrailingDot(domain).len else domain.len;
    if (end <= normalized_buf.len) {
        for (domain[0..end], 0..) |ch, idx| {
            normalized_buf[idx] = std.ascii.toLower(ch);
        }
        hasher.update(normalized_buf[0..end]);
    } else {
        hasher.update(domain[0..end]);
    }
    return hasher.final();
}
