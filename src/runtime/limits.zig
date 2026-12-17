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
const REFRESH_QUEUE_CAPACITY_PER_ACTIVE: usize = 1024;

pub const ListenerRuntime = struct {
    workers: usize,
    capacity: usize,
};

pub fn refreshQueueCapacity(active_limit: usize) usize {
    return @max(1, active_limit * REFRESH_QUEUE_CAPACITY_PER_ACTIVE);
}
