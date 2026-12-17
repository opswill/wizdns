// Snapshot source callback types registered by metrics collector.

const std = @import("std");
const runtime_snapshot = @import("metrics_runtime_snapshot.zig");
const snapshots = @import("metrics_snapshots.zig");

pub const ListenerRuntimeSnapshotFn = runtime_snapshot.ListenerRuntimeSnapshotFn;
pub const UpstreamSnapshotFn = *const fn (*anyopaque) snapshots.UpstreamSnapshot;
pub const UpstreamGroupSnapshotFn = *const fn (*anyopaque, std.mem.Allocator) anyerror!snapshots.UpstreamGroupSnapshot;
pub const ResourceSnapshotFn = *const fn (*anyopaque, std.mem.Allocator) anyerror![]snapshots.ResourceSnapshot;
pub const RefreshSnapshotFn = *const fn (*anyopaque) snapshots.RefreshSnapshot;

pub const ListenerRuntimeSource = struct {
    ctx: *anyopaque,
    snapshot_fn: ListenerRuntimeSnapshotFn,
};

pub const UpstreamSource = struct {
    ctx: *anyopaque,
    snapshot_fn: UpstreamSnapshotFn,
};

pub const UpstreamGroupSource = struct {
    ctx: *anyopaque,
    snapshot_fn: UpstreamGroupSnapshotFn,
};

pub const ResourceSnapshotSource = struct {
    ctx: *anyopaque,
    snapshot_fn: ResourceSnapshotFn,
};

pub const RefreshSnapshotSource = struct {
    ctx: *anyopaque,
    snapshot_fn: RefreshSnapshotFn,
};
