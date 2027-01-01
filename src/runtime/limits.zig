// src/runtime/limits.zig - small config-domain runtime budget derivation

pub const DEFAULT_LISTENER_WORKER_COUNT: usize = 2;
pub const DEFAULT_DOH_STREAM_WORKER_COUNT: usize = 4;
pub const DEFAULT_LISTENER_QUERY_CONCURRENCY: usize = 512;
pub const DEFAULT_UPSTREAM_QUERY_CONCURRENCY: usize = 64;
pub const DEFAULT_REFRESH_CONCURRENCY: usize = 2;
pub const MAX_LISTENER_WORKER_COUNT: usize = 256;
pub const MAX_LISTENER_QUERY_CONCURRENCY: usize = 262_144;
pub const MAX_UPSTREAM_QUERY_CONCURRENCY: usize = 4096;
pub const MAX_REFRESH_CONCURRENCY: usize = 256;
pub const RefreshBudget = struct {
    waiting: usize = 0,
    active: usize = 0,
    payload_bytes: usize = 0,
};

pub const ListenerRuntime = struct {
    workers: usize,
    capacity: usize,
};

pub fn refreshBudget(active: usize) RefreshBudget {
    // Slots bound small requests. A separate byte limit bounds large EDNS payloads.
    return .{ .waiting = active * 1024, .active = active, .payload_bytes = active * 256 * 1024 };
}
