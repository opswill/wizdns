// Shared transport limits for QUIC listeners.

const platform = @import("../../platform/mod.zig");

const ngtcp2 = platform.bindings.quic;

pub const MAX_IDLE_TIMEOUT_NS: u64 = 15 * ngtcp2.c.NGTCP2_SECONDS;
