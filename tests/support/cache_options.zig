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

pub fn key(listener: ?[]const u8, upstream: []const u8, rule: ?usize, packet: []const u8, transport: wizdns.wire.dns.query_variant.TransportProfile) ![]const u8 {
    const dns = wizdns.wire.dns;
    var name: [dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const parsed = try dns.parseRequestWithHeaderIntoBuffer(packet, &name);
    const context = wizdns.internals.query_cache_key.Context{
        .qclass = parsed.class,
        .arcount = parsed.header.arcount,
        .wire_len = parsed.wire_name_len,
        .fold_case = true,
        .opt = parsed.opt,
        .transport = transport,
    };
    return context.encode(packet, parsed.qtype, listener, upstream, rule);
}
