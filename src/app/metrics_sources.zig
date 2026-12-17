// src/app/metrics_sources.zig - service metric snapshot callbacks

const std = @import("std");
const metrics = @import("../observability/metrics.zig");
const query_mod = @import("../query/mod.zig");
const resources = @import("../resources/mod.zig");
const upstream = @import("../upstream/mod.zig");

pub fn snapshotUpstreamGroupMetrics(ctx: *anyopaque, allocator: std.mem.Allocator) anyerror!metrics.UpstreamGroupSnapshot {
    const group_ptr: *upstream.Group = @ptrCast(@alignCast(ctx));
    return group_ptr.snapshotMetrics(allocator);
}

pub fn snapshotUpstreamMetrics(ctx: *anyopaque) metrics.UpstreamSnapshot {
    const server_ptr: *upstream.Server = @ptrCast(@alignCast(ctx));
    return server_ptr.snapshotMetrics();
}

pub fn snapshotResourceMetrics(ctx: *anyopaque, allocator: std.mem.Allocator) anyerror![]metrics.ResourceSnapshot {
    const manager: *resources.ResourceManager = @ptrCast(@alignCast(ctx));
    return manager.snapshotMetrics(allocator);
}

pub fn snapshotRefreshMetrics(ctx: *anyopaque) metrics.RefreshSnapshot {
    const queue: *query_mod.RefreshQueue = @ptrCast(@alignCast(ctx));
    const stats = queue.snapshotStats();
    return .{
        .queue_depth = stats.depth,
        .active = stats.active,
        .queue_total = stats.queue_total,
        .processed_total = stats.processed_total,
        .rejected_total = stats.rejected_total,
        .coalesced_total = stats.coalesced_total,
    };
}
