// Verifies shared packet storage behavior for DNS answers.

const std = @import("std");
const wizdns = @import("wizdns");

const dns_helpers = @import("../../support/dns/dns_helpers.zig");
const buildDnsQuery = dns_helpers.buildDnsQuery;
const buildAResponse = dns_helpers.buildAResponse;
const cacheOptions = @import("../../support/cache_options.zig").make;

test "cache.packet_store: hit patches id question case and TTL metadata" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(16, 1024 * 1024);
    options.max_ttl = 30;
    const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, options);
    defer cache.deinit();

    const lower_query = try buildDnsQuery(allocator, 0x1111, "example.com", 1);
    defer allocator.free(lower_query);
    const upper_query = try buildDnsQuery(allocator, 0x2222, "ExAmPlE.CoM", 1);
    defer allocator.free(upper_query);
    const response = try buildAResponse(allocator, lower_query, 60);
    defer allocator.free(response);

    try std.testing.expect(try cache.store("packet-key", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    try std.testing.expectEqual(@as(u32, 60), std.mem.readInt(u32, response[response.len - 10 ..][0..4], .big));
    const hit = try cache.lookup("packet-key", upper_query, wizdns.cache.policy_epoch.current(), allocator) orelse return error.TestExpectedCacheHit;
    defer allocator.free(hit.packet);

    try std.testing.expectEqualSlices(u8, upper_query[0..2], hit.packet[0..2]);
    try std.testing.expectEqualSlices(u8, upper_query[12 .. upper_query.len - 4], hit.packet[12 .. upper_query.len - 4]);
    try std.testing.expectEqual(@as(u32, 30), std.mem.readInt(u32, hit.packet[response.len - 10 ..][0..4], .big));
    try std.testing.expect(try cache.lookup("packet-key", upper_query, 0, allocator) == null);
}

test "cache.packet_store: incomplete replies and high-bit TTLs cannot replace complete answers" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, cacheOptions(4, 1024 * 1024));
    defer cache.deinit();
    const query = try buildDnsQuery(allocator, 1, "cache-validity.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 60);
    defer allocator.free(response);
    try std.testing.expect(try cache.store("existing", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));

    for ([_]struct { flags: u16, ttl: u32 }{
        .{ .flags = 0x8380, .ttl = 60 },
        .{ .flags = 0x8180, .ttl = 0x80000000 },
        .{ .flags = 0x8180, .ttl = 0xffffffff },
    }) |invalid| {
        std.mem.writeInt(u16, response[2..4], invalid.flags, .big);
        std.mem.writeInt(u32, response[query.len + 6 ..][0..4], invalid.ttl, .big);
        try std.testing.expect(!try cache.store("new", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
        try std.testing.expect(!try cache.store("existing", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    }
    try std.testing.expect(try cache.lookup("new", query, wizdns.cache.policy_epoch.current(), allocator) == null);
    const hit = try cache.lookup("existing", query, wizdns.cache.policy_epoch.current(), allocator) orelse return error.TestExpectedCacheHit;
    defer allocator.free(hit.packet);
    try std.testing.expectEqual(@as(u16, 0x8180), std.mem.readInt(u16, hit.packet[2..4], .big));
    try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);

    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u32, response[query.len + 6 ..][0..4], 0x7fffffff, .big);
    try std.testing.expect(try cache.store("max-valid", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
}

test "cache.packet_store: requires one capacity and accepts an entry-only limit" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(1, 1);
    options.max_entries = null;
    options.max_bytes = null;
    try std.testing.expectError(error.InvalidCacheSize, wizdns.cache.packet_store.PacketStore.init(allocator, options));
    options.max_entries = 64;
    const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, options);
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "unbounded.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);
    for ([_][]const u8{ "first", "second", "third" }) |key| {
        try std.testing.expect(try cache.store(key, response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    }
    try std.testing.expectEqual(@as(usize, 3), cache.stats().entries);
    try std.testing.expect(cache.stats().total_bytes > 1);
    try std.testing.expectEqual(@as(u64, 0), cache.stats().evictions);
}

test "cache.key: matched rule IDs distinguish routes" {
    var a_buf: [256]u8 = undefined;
    var b_buf: [256]u8 = undefined;
    const base = wizdns.cache.key.Input{
        .qname = "example.com",
        .qtype = 1,
        .qclass = 1,
        .listener = "udp-main",
        .upstream = "primary",
        .matched_rule_id = 1,
        .variant = "variant",
    };
    const a = try wizdns.cache.key.encode(base, &a_buf);
    try std.testing.expectEqualSlices(u8, "\x00\x00\x00\x0bexample.com\x00\x01\x00\x01" ++
        "\x00\x00\x00\x08udp-main\x00\x00\x00\x07primary" ++
        "\x00\x00\x00\x01\x00\x00\x00\x07variant", a);
    try std.testing.expectError(error.WriteFailed, wizdns.cache.key.encode(base, b_buf[0 .. a.len - 1]));
    var other = base;
    other.matched_rule_id = 2;
    const b = try wizdns.cache.key.encode(other, &b_buf);
    try std.testing.expect(!std.mem.eql(u8, a, b));

    for (0..a.len) |size| try std.testing.expectError(error.WriteFailed, wizdns.cache.key.encode(base, b_buf[0..size]));
}

test "cache.packet_store: full keys isolate response contexts and CLOCK respects capacity" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, cacheOptions(1, 1024 * 1024));
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "clock.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);

    try std.testing.expect(try cache.store("route-a", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    try std.testing.expect(try cache.store("route-b", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    try std.testing.expect(try cache.lookup("route-a", query, wizdns.cache.policy_epoch.current(), allocator) == null);
    const hit = try cache.lookup("route-b", query, wizdns.cache.policy_epoch.current(), allocator) orelse return error.TestExpectedCacheHit;
    defer allocator.free(hit.packet);
    try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);
}

test "cache.packet_store: keys sharing low hash bits spread across shards and survive map growth" {
    const a = std.testing.allocator;
    const cache = try wizdns.cache.packet_store.PacketStore.init(a, cacheOptions(512, 16 * 1024 * 1024));
    defer cache.deinit();
    cache.hash_seed = 0;
    try std.testing.expectEqual(16, cache.shard_count);
    const query = try buildDnsQuery(a, 1, "shards.test", 1);
    defer a.free(query);
    const response = try buildAResponse(a, query, 60);
    defer a.free(response);

    var keys: [128][4]u8 = undefined;
    var n: u32 = 0;
    for (&keys) |*key| {
        while (true) {
            std.mem.writeInt(u32, key, n, .big);
            n += 1;
            if (std.hash.Wyhash.hash(cache.hash_seed, key) & 15 == 0) break;
        }
        try std.testing.expect(try cache.store(key, response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    }
    try std.testing.expectEqual(keys.len, cache.stats().entries);
    for (&keys) |*key| {
        const hit = try cache.lookup(key, query, wizdns.cache.policy_epoch.current(), a) orelse return error.TestExpectedCacheHit;
        defer a.free(hit.packet);
    }
}

test "cache.packet_store: hit copy reports allocation failure" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, cacheOptions(4, 1024 * 1024));
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "allocation.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);
    try std.testing.expect(try cache.store("allocation-key", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));

    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, cache.lookup("allocation-key", query, wizdns.cache.policy_epoch.current(), failing.allocator()));
    try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);
}

test "cache.packet_store: replacement and full-cache eviction reuse existing map capacity" {
    const allocator = std.testing.allocator;
    inline for (.{ false, true }) |byte_limit_only| {
        var failing = std.testing.FailingAllocator.init(allocator, .{});
        var options = cacheOptions(6, 8192);
        options.max_entry_size = 4096;
        const query = try buildDnsQuery(allocator, 1, "replace.example", 1);
        defer allocator.free(query);
        const response = try buildAResponse(allocator, query, 60);
        defer allocator.free(response);
        if (byte_limit_only) {
            const probe = try wizdns.cache.packet_store.PacketStore.init(allocator, options);
            defer probe.deinit();
            try std.testing.expect(try probe.store("a", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
            options.max_entries = null;
            options.max_bytes = probe.stats().total_bytes * 6;
            options.max_entry_size = @intCast(options.max_bytes.? / 2);
        }
        const cache = try wizdns.cache.packet_store.PacketStore.init(failing.allocator(), options);
        defer cache.deinit();
        try std.testing.expectEqual(@as(usize, 1), cache.shard_count);

        // Six entries fill the initial hash table's usable capacity.
        const keys = [_][]const u8{ "a", "b", "c", "d", "e", "f" };
        for (keys) |key| try std.testing.expect(try cache.store(key, response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
        const before = cache.stats();

        response[response.len - 1] = 9;
        failing.fail_index = failing.alloc_index;
        try std.testing.expectError(error.OutOfMemory, cache.store("a", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
        const old = try cache.lookup("a", query, wizdns.cache.policy_epoch.current(), allocator) orelse return error.TestExpectedCacheHit;
        defer allocator.free(old.packet);
        try std.testing.expectEqual(@as(u8, 4), old.packet[old.packet.len - 1]);

        // Permit the replacement entry allocation, but no hash table growth.
        failing.fail_index = failing.alloc_index + 1;
        try std.testing.expect(try cache.store("a", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
        for (keys, 0..) |key, index| {
            const hit = try cache.lookup(key, query, wizdns.cache.policy_epoch.current(), allocator) orelse return error.TestExpectedCacheHit;
            defer allocator.free(hit.packet);
            try std.testing.expectEqual(@as(u8, if (index == 0) 9 else 4), hit.packet[hit.packet.len - 1]);
        }
        const after = cache.stats();
        try std.testing.expectEqual(before.entries, after.entries);
        try std.testing.expectEqual(before.total_bytes, after.total_bytes);
        try std.testing.expectEqual(before.evictions, after.evictions);

        const retained_bytes = failing.allocated_bytes - failing.freed_bytes;
        const allocations = failing.alloc_index;
        failing.fail_index = allocations + 1;
        try std.testing.expect(try cache.store("g", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
        try std.testing.expectEqual(allocations + 1, failing.alloc_index);
        try std.testing.expectEqual(retained_bytes, failing.allocated_bytes - failing.freed_bytes);
        const evicted = cache.stats();
        try std.testing.expectEqual(before.entries, evicted.entries);
        try std.testing.expectEqual(before.total_bytes, evicted.total_bytes);
        try std.testing.expectEqual(before.evictions + 1, evicted.evictions);
        try std.testing.expectEqual(@as(u8, 4), old.packet[old.packet.len - 1]);
        const inserted = try cache.lookup("g", query, wizdns.cache.policy_epoch.current(), allocator) orelse return error.TestExpectedCacheHit;
        defer allocator.free(inserted.packet);
        try std.testing.expectEqual(@as(u8, 9), inserted.packet[inserted.packet.len - 1]);
    }
}

test "cache.packet_store: byte budget rejects oversized owned entry before insertion" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(16, 512);
    options.max_entry_size = 64;
    const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, options);
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "budget.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);
    const key = try allocator.alloc(u8, 512);
    defer allocator.free(key);
    @memset(key, 'k');

    try std.testing.expect(!try cache.store(key, response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    try std.testing.expectEqual(@as(u64, 1), cache.stats().uncacheable);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().entries);
}

test "cache.packet_store: shard count adapts to configured maximum packet size" {
    var options = cacheOptions(1024, 1024 * 1024);
    const cache = try wizdns.cache.packet_store.PacketStore.init(std.testing.allocator, options);
    defer cache.deinit();
    options.max_entry_size = 1024;
    const smaller_packets = try wizdns.cache.packet_store.PacketStore.init(std.testing.allocator, options);
    defer smaller_packets.deinit();

    try std.testing.expect(cache.shard_count > 1);
    try std.testing.expect(cache.shard_count < smaller_packets.shard_count);
}

test "cache.store: policy change rejects an in-flight result" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, cacheOptions(4, 1024 * 1024));
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "epoch.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);

    const query_epoch = wizdns.cache.policy_epoch.current();
    const current = wizdns.cache.policy_epoch.bump();
    try std.testing.expect(try cache.store("epoch-key", response, 1, .{ .policy_epoch = current }));
    try std.testing.expectError(error.Superseded, cache.store("epoch-key", response, 1, .{ .policy_epoch = query_epoch }));
    try std.testing.expect(try cache.lookup("epoch-key", query, query_epoch, allocator) == null);
    const hit = (try cache.lookup("epoch-key", query, current, allocator)).?;
    allocator.free(hit.packet);
}

test "cache rule IDs reserve zero and reject overflow before increment" {
    const query = try buildDnsQuery(std.testing.allocator, 1, "example.test", 1);
    defer std.testing.allocator.free(query);
    _ = try @import("../../support/cache_options.zig").key(null, "local", std.math.maxInt(u32) - 1, query, .stream);
    for ([_]usize{ std.math.maxInt(u32), std.math.maxInt(usize) }) |idx| {
        try std.testing.expectError(error.RuleIndexOverflow, @import("../../support/cache_options.zig").key(null, "local", idx, query, .stream));
    }
}

test "late refresh cannot overwrite a newer answer or recreate an evicted key" {
    const a = std.testing.allocator;
    const store = try wizdns.cache.packet_store.PacketStore.init(a, cacheOptions(1, 1024 * 1024));
    defer store.deinit();
    const query = try buildDnsQuery(a, 1, "refresh.example", 1);
    defer a.free(query);
    const answer = try buildAResponse(a, query, 60);
    defer a.free(answer);
    const epoch = wizdns.cache.policy_epoch.current();
    try std.testing.expect(try store.store("key", answer, 1, .{ .policy_epoch = epoch }));
    const hit = (try store.lookup("key", query, epoch, a)).?;
    defer a.free(hit.packet);
    try std.testing.expect(store.refreshCurrent("key", epoch, hit.generation));
    try std.testing.expectEqual(1, store.stats().hits);
    answer[answer.len - 1] = 9;
    try std.testing.expect(try store.store("key", answer, 1, .{ .policy_epoch = epoch }));
    try std.testing.expect(!store.refreshCurrent("key", epoch, hit.generation));
    try std.testing.expectError(error.Superseded, store.store("key", hit.packet, 1, .{ .policy_epoch = epoch, .expected_generation = hit.generation }));
    const newer = (try store.lookup("key", query, epoch, a)).?;
    defer a.free(newer.packet);
    try std.testing.expectEqual(9, newer.packet[newer.packet.len - 1]);
    try std.testing.expect(try store.store("other", answer, 1, .{ .policy_epoch = epoch }));
    try std.testing.expectError(error.Superseded, store.store("key", hit.packet, 1, .{ .policy_epoch = epoch, .expected_generation = newer.generation }));
    try std.testing.expect(!store.refreshCurrent("key", epoch, newer.generation));
    try std.testing.expectEqual(1, store.stats().evictions);
}

test "CLOCK grants bounded second chances within a fully referenced shard" {
    const a = std.testing.allocator;
    const store = try wizdns.cache.packet_store.PacketStore.init(a, cacheOptions(1024, 16 * 1024 * 1024));
    defer store.deinit();
    const packet = try buildDnsQuery(a, 1, "clock.test", 1);
    defer a.free(packet);
    const answer = try buildAResponse(a, packet, 60);
    defer a.free(answer);
    store.hash_seed = 0;
    var n: u32 = 0;
    for (0..65) |_| {
        var key: [4]u8 = undefined;
        while (true) {
            std.mem.writeInt(u32, &key, n, .big);
            n += 1;
            if ((std.hash.Wyhash.hash(0, &key) >> 52) & 15 == 0) break;
        }
        try std.testing.expect(try store.store(&key, answer, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
    }
    const shard = &store.shards[0];
    try std.testing.expectEqual(64, shard.map.count());
    try std.testing.expectEqual(1, store.stats().evictions);
    var cleared: usize = 0;
    var it = shard.map.valueIterator();
    while (it.next()) |entry| {
        if (entry.*.referenced.load(.monotonic) == 0) cleared += 1;
    }
    try std.testing.expectEqual(32, cleared);
}

test "stale cache patches only the copy and stops serving outside the window" {
    const a = std.testing.allocator;
    var options = cacheOptions(1, 1024 * 1024);
    options.stale_ttl = 2;
    options.stale_reply_ttl = 0;
    options.prefetch_threshold = 0.5;
    const store = try wizdns.cache.packet_store.PacketStore.init(a, options);
    defer store.deinit();
    const packet = try buildDnsQuery(a, 1, "stale.test", 1);
    defer a.free(packet);
    const answer = try buildAResponse(a, packet, 60);
    defer a.free(answer);
    const epoch = wizdns.cache.policy_epoch.current();
    try std.testing.expect(try store.store("k", answer, 1, .{ .policy_epoch = epoch }));
    const entry = store.shards[0].clock_hand.?;
    entry.expires_at_ns = wizdns.platform.compat.time.monotonicNs();
    const stale = (try store.lookup("k", packet, epoch, a)).?;
    defer a.free(stale.packet);
    try std.testing.expect(stale.is_stale and !stale.needs_prefetch);
    try std.testing.expectEqual(0, std.mem.readInt(u32, stale.packet[packet.len + 6 ..][0..4], .big));
    entry.expires_at_ns -|= 2 * std.time.ns_per_s;
    try std.testing.expect(try store.lookup("k", packet, epoch, a) == null);
    try std.testing.expectEqual(1, store.stats().expired_misses);
}

test "refresh invalidates only its own generation on zero TTL or response policy" {
    const a = std.testing.allocator;
    var options = cacheOptions(4, 1024 * 1024);
    options.min_ttl = 30;
    options.stale_ttl = 300;
    const store = try wizdns.cache.packet_store.PacketStore.init(a, options);
    defer store.deinit();
    const query = try buildDnsQuery(a, 1, "refresh.example", 1);
    defer a.free(query);
    const answer = try buildAResponse(a, query, 60);
    defer a.free(answer);
    const zero = try buildAResponse(a, query, 0);
    defer a.free(zero);
    const epoch = wizdns.cache.policy_epoch.current();
    try std.testing.expect(!try store.store("key", zero, 1, .{ .policy_epoch = epoch }));
    const nx = try wizdns.wire.dns.buildRejectResponse(query, 3, a);
    defer a.free(nx);
    for ([_][]const u8{ answer, nx, zero }, [_]bool{ false, false, true }) |response, allow| {
        try std.testing.expect(try store.store("key", answer, 1, .{ .policy_epoch = epoch }));
        const hit = (try store.lookup("key", query, epoch, a)).?;
        defer a.free(hit.packet);
        try std.testing.expectError(error.Superseded, store.store("key", response, 1, .{ .policy_epoch = epoch, .expected_generation = hit.generation - 1, .allow_store = allow }));
        try std.testing.expectError(error.Superseded, store.store("key", response, 1, .{ .policy_epoch = epoch + 1, .expected_generation = hit.generation, .allow_store = allow }));
        const write = wizdns.cache.packet_store.PacketStore.Write{ .policy_epoch = epoch, .expected_generation = hit.generation, .allow_store = allow };
        const failure = try wizdns.wire.dns.buildRejectResponse(query, 2, a);
        defer a.free(failure);
        try std.testing.expect(!try store.store("key", failure, 1, write));
        failure[2] |= 0x02;
        failure[3] = 0x83;
        try std.testing.expect(!try store.store("key", failure, 1, write));
        try std.testing.expect(!try store.store("key", nx, 1, .{ .policy_epoch = epoch, .expected_generation = hit.generation }));
        try std.testing.expect(store.refreshCurrent("key", epoch, hit.generation));
        try std.testing.expect(!try store.store("key", response, 1, write));
        try std.testing.expect(!store.refreshCurrent("key", epoch, hit.generation));
        try std.testing.expectEqual(0, store.stats().entries);
        try std.testing.expectEqual(0, store.stats().total_bytes);
    }
}
