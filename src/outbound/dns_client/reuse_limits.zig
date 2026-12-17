// Shared retention limits for reusable outbound DNS clients.

const std = @import("std");

pub const IDLE_TIMEOUT_NS: u64 = 30 * std.time.ns_per_s;
pub const REQUEST_BUFFER_RETAIN_BYTES: usize = 8 * 1024;
pub const RESPONSE_BUFFER_RETAIN_BYTES: usize = 32 * 1024;
