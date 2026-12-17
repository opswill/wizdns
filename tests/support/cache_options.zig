// tests/support/cache_options.zig - explicit cache options for module tests

const wizdns = @import("wizdns");

pub fn make(max_entries: usize, max_bytes: u64) wizdns.cache.packet_store.Options {
    return .{
        .max_entries = max_entries,
        .max_bytes = max_bytes,
        .max_entry_size = wizdns.wire.dns.framing.MAX_PAYLOAD_BYTES,
        .min_ttl = 0,
        .max_ttl = 86400,
        .negative_max_ttl = 300,
        .stale_ttl = null,
        .stale_reply_ttl = 30,
        .prefetch_threshold = null,
        .refresh_timeout_ms = 100,
    };
}
