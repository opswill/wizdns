// Verifies shared packet storage behavior used by both DNS caches.

const std = @import("std");
const wizdns = @import("wizdns");

const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;
const cacheOptions = @import("../../support/cache_options.zig").make;

fn buildAResponse(allocator: std.mem.Allocator, query: []const u8, ttl: u32) ![]u8 {
    var response = try allocator.alloc(u8, query.len + 16);
    @memcpy(response[0..query.len], query);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 1, .big);
    response[query.len] = 0xc0;
    response[query.len + 1] = 0x0c;
    std.mem.writeInt(u16, response[query.len + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u16, response[query.len + 4 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[query.len + 6 ..][0..4], ttl, .big);
    std.mem.writeInt(u16, response[query.len + 10 ..][0..2], 4, .big);
    response[query.len + 12 ..][0..4].* = .{ 1, 2, 3, 4 };
    return response;
}

test "cache.packet: hit patches id question case and TTL metadata" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(16, 1024 * 1024);
    options.max_ttl = 30;
    const cache = try wizdns.cache.PacketCache.init(allocator, options);
    defer cache.deinit();

    const lower_query = try buildDnsQuery(allocator, 0x1111, "example.com", 1);
    defer allocator.free(lower_query);
    const upper_query = try buildDnsQuery(allocator, 0x2222, "ExAmPlE.CoM", 1);
    defer allocator.free(upper_query);
    const response = try buildAResponse(allocator, lower_query, 60);
    defer allocator.free(response);

    try std.testing.expect(try cache.store("packet-key", response, 1, 7));
    try std.testing.expectEqual(@as(u32, 60), std.mem.readInt(u32, response[response.len - 10 ..][0..4], .big));
    const hit = try cache.lookup("packet-key", upper_query, 7, allocator) orelse return error.TestExpectedCacheHit;
    defer allocator.free(hit.packet);

    try std.testing.expectEqualSlices(u8, upper_query[0..2], hit.packet[0..2]);
    try std.testing.expectEqualSlices(u8, upper_query[12 .. upper_query.len - 4], hit.packet[12 .. upper_query.len - 4]);
    try std.testing.expectEqual(@as(u32, 30), std.mem.readInt(u32, hit.packet[response.len - 10 ..][0..4], .big));
    try std.testing.expect(try cache.lookup("packet-key", upper_query, 8, allocator) == null);
}

test "cache.packet: incomplete replies and high-bit TTLs cannot replace complete answers" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.PacketCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer cache.deinit();
    const query = try buildDnsQuery(allocator, 1, "cache-validity.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 60);
    defer allocator.free(response);
    try std.testing.expect(try cache.store("existing", response, 1, 1));

    for ([_]struct { flags: u16, ttl: u32 }{
        .{ .flags = 0x8380, .ttl = 60 },
        .{ .flags = 0x8180, .ttl = 0x80000000 },
        .{ .flags = 0x8180, .ttl = 0xffffffff },
    }) |invalid| {
        std.mem.writeInt(u16, response[2..4], invalid.flags, .big);
        std.mem.writeInt(u32, response[query.len + 6 ..][0..4], invalid.ttl, .big);
        try std.testing.expect(!try cache.store("new", response, 1, 1));
        try std.testing.expect(!try cache.store("existing", response, 1, 1));
    }
    try std.testing.expect(try cache.lookup("new", query, 1, allocator) == null);
    const hit = try cache.lookup("existing", query, 1, allocator) orelse return error.TestExpectedCacheHit;
    defer allocator.free(hit.packet);
    try std.testing.expectEqual(@as(u16, 0x8180), std.mem.readInt(u16, hit.packet[2..4], .big));
    try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);

    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u32, response[query.len + 6 ..][0..4], 0x7fffffff, .big);
    try std.testing.expect(try cache.store("max-valid", response, 1, 1));
}

test "cache.packet: omitted entry and byte limits remain unbounded" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(1, 1);
    options.max_entries = null;
    options.max_bytes = null;
    const cache = try wizdns.cache.PacketCache.init(allocator, options);
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "unbounded.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);
    for ([_][]const u8{ "first", "second", "third" }) |key| {
        try std.testing.expect(try cache.store(key, response, 1, 1));
    }
    try std.testing.expectEqual(@as(usize, 3), cache.stats().entries);
    try std.testing.expect(cache.stats().total_bytes > 1);
    try std.testing.expectEqual(@as(u64, 0), cache.stats().evictions);
}

test "cache.key: response keys isolate matched rule" {
    var a_buf: [256]u8 = undefined;
    var b_buf: [256]u8 = undefined;
    const base = wizdns.cache.key.ResponseInput{
        .qname = "example.com",
        .qtype = 1,
        .qclass = 1,
        .listener = "udp-main",
        .upstream = "primary",
        .matched_rule_id = 1,
        .variant = "variant",
    };
    const a = try wizdns.cache.key.encodeResponse(base, &a_buf);
    try std.testing.expectEqualSlices(u8, "\x01\x01\x00\x00\x00\x0bexample.com\x00\x01\x00\x01" ++
        "\x00\x00\x00\x08udp-main\x00\x00\x00\x07primary" ++
        "\x00\x00\x00\x01\x00\x00\x00\x07variant", a);
    try std.testing.expectError(error.WriteFailed, wizdns.cache.key.encodeResponse(base, b_buf[0 .. a.len - 1]));
    var other = base;
    other.matched_rule_id = 2;
    const b = try wizdns.cache.key.encodeResponse(other, &b_buf);
    try std.testing.expect(!std.mem.eql(u8, a, b));

    var packet_buf: [256]u8 = undefined;
    const packet = try wizdns.cache.key.encodePacket(.{
        .qname = base.qname,
        .qtype = base.qtype,
        .qclass = base.qclass,
        .listener = base.listener,
        .source = .none,
        .variant = base.variant,
    }, &packet_buf);
    try std.testing.expect(!std.mem.eql(u8, a, packet));
}

test "cache.key: packet source bytes and exact output bounds" {
    const key = wizdns.cache.key;
    const sources = [_]key.SourceAddress{ .none, .{ .ip4 = .{ 192, 0, 2, 1 } }, .{ .ip6 = @splat(0xab) } };
    const source_bytes = [_][]const u8{ "\x00", "\x04\xc0\x00\x02\x01", "\x06" ++ @as([16]u8, @splat(0xab)) };
    for (sources, source_bytes) |source, bytes| {
        const input = key.PacketInput{ .qname = "a", .qtype = 28, .qclass = 1, .listener = "", .source = source, .variant = "v" };
        const prefix = "\x01\x00\x00\x00\x00\x01a\x00\x1c\x00\x01\x00\x00\x00\x00";
        const suffix = "\x00\x00\x00\x01v";
        const len = prefix.len + bytes.len + suffix.len;
        var buf: [64]u8 = undefined;
        for (0..len) |size| try std.testing.expectError(error.WriteFailed, key.encodePacket(input, buf[0..size]));
        const packet = try key.encodePacket(input, buf[0..len]);
        try std.testing.expectEqualSlices(u8, prefix, packet[0..prefix.len]);
        try std.testing.expectEqualSlices(u8, bytes, packet[prefix.len..][0..bytes.len]);
        try std.testing.expectEqualSlices(u8, suffix, packet[prefix.len + bytes.len ..]);
    }
}

test "cache.packet: full keys isolate response contexts and CLOCK respects capacity" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.ResponseCache.init(allocator, cacheOptions(1, 1024 * 1024));
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "clock.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);

    try std.testing.expect(try cache.store("route-a", response, 1, 1));
    try std.testing.expect(try cache.store("route-b", response, 1, 1));
    try std.testing.expect(try cache.lookup("route-a", query, 1, allocator) == null);
    const hit = try cache.lookup("route-b", query, 1, allocator) orelse return error.TestExpectedCacheHit;
    defer allocator.free(hit.packet);
    try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);
}

test "cache.packet: keys sharing low hash bits spread across shards and survive map growth" {
    const a = std.testing.allocator;
    const cache = try wizdns.cache.PacketCache.init(a, cacheOptions(512, 16 * 1024 * 1024));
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
        try std.testing.expect(try cache.store(key, response, 1, 1));
    }
    try std.testing.expectEqual(keys.len, cache.stats().entries);
    for (&keys) |*key| {
        const hit = try cache.lookup(key, query, 1, a) orelse return error.TestExpectedCacheHit;
        defer a.free(hit.packet);
    }
}

test "cache.packet: hit copy reports allocation failure" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.PacketCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "allocation.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);
    try std.testing.expect(try cache.store("allocation-key", response, 1, 1));

    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, cache.lookup("allocation-key", query, 1, failing.allocator()));
    try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);
}

test "cache.packet: replacement and full-cache eviction reuse existing map capacity" {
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
            const probe = try wizdns.cache.PacketCache.init(allocator, options);
            defer probe.deinit();
            try std.testing.expect(try probe.store("a", response, 1, 1));
            options.max_entries = null;
            options.max_bytes = probe.stats().total_bytes * 6;
            options.max_entry_size = @intCast(options.max_bytes.? / 2);
        }
        const cache = try wizdns.cache.PacketCache.init(failing.allocator(), options);
        defer cache.deinit();
        try std.testing.expectEqual(@as(usize, 1), cache.shard_count);

        // Six entries fill the initial hash table's usable capacity.
        const keys = [_][]const u8{ "a", "b", "c", "d", "e", "f" };
        for (keys) |key| try std.testing.expect(try cache.store(key, response, 1, 1));
        const before = cache.stats();

        response[response.len - 1] = 9;
        failing.fail_index = failing.alloc_index;
        try std.testing.expectError(error.OutOfMemory, cache.store("a", response, 1, 1));
        const old = try cache.lookup("a", query, 1, allocator) orelse return error.TestExpectedCacheHit;
        defer allocator.free(old.packet);
        try std.testing.expectEqual(@as(u8, 4), old.packet[old.packet.len - 1]);

        // Permit the replacement entry allocation, but no hash table growth.
        failing.fail_index = failing.alloc_index + 1;
        try std.testing.expect(try cache.store("a", response, 1, 1));
        for (keys, 0..) |key, index| {
            const hit = try cache.lookup(key, query, 1, allocator) orelse return error.TestExpectedCacheHit;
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
        try std.testing.expect(try cache.store("g", response, 1, 1));
        try std.testing.expectEqual(allocations + 1, failing.alloc_index);
        try std.testing.expectEqual(retained_bytes, failing.allocated_bytes - failing.freed_bytes);
        const evicted = cache.stats();
        try std.testing.expectEqual(before.entries, evicted.entries);
        try std.testing.expectEqual(before.total_bytes, evicted.total_bytes);
        try std.testing.expectEqual(before.evictions + 1, evicted.evictions);
        try std.testing.expectEqual(@as(u8, 4), old.packet[old.packet.len - 1]);
        const inserted = try cache.lookup("g", query, 1, allocator) orelse return error.TestExpectedCacheHit;
        defer allocator.free(inserted.packet);
        try std.testing.expectEqual(@as(u8, 9), inserted.packet[inserted.packet.len - 1]);
    }
}

test "cache.packet: byte budget rejects oversized owned entry before insertion" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(16, 512);
    options.max_entry_size = 64;
    const cache = try wizdns.cache.PacketCache.init(allocator, options);
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "budget.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);
    const key = try allocator.alloc(u8, 512);
    defer allocator.free(key);
    @memset(key, 'k');

    try std.testing.expect(!try cache.store(key, response, 1, 1));
    try std.testing.expectEqual(@as(u64, 1), cache.stats().uncacheable);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().entries);
}

test "cache.packet: shard count adapts to configured maximum packet size" {
    var options = cacheOptions(1024, 1024 * 1024);
    const cache = try wizdns.cache.ResponseCache.init(std.testing.allocator, options);
    defer cache.deinit();
    options.max_entry_size = 1024;
    const smaller_packets = try wizdns.cache.ResponseCache.init(std.testing.allocator, options);
    defer smaller_packets.deinit();

    try std.testing.expect(cache.shard_count > 1);
    try std.testing.expect(cache.shard_count < smaller_packets.shard_count);
}

test "query.cache_write: policy change rejects an in-flight result" {
    const allocator = std.testing.allocator;
    const cache = try wizdns.cache.PacketCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer cache.deinit();

    const query = try buildDnsQuery(allocator, 1, "epoch.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 30);
    defer allocator.free(response);

    const query_epoch = wizdns.cache.policy_epoch.current();
    _ = wizdns.cache.policy_epoch.bump();
    try std.testing.expect(!wizdns.query.cache_write.packet(cache, "epoch-key", 1, response, query_epoch, "epoch"));
    try std.testing.expectEqual(@as(usize, 0), cache.stats().entries);
}

test "response cache rule IDs reserve zero and reject overflow before increment" {
    const key = wizdns.internals.query_cache_key;
    const query = try buildDnsQuery(std.testing.allocator, 1, "example.test", 1);
    defer std.testing.allocator.free(query);
    _ = try key.response("example.test", 1, 1, null, "local", std.math.maxInt(u32) - 1, query, .stream);
    for ([_]usize{ std.math.maxInt(u32), std.math.maxInt(usize) }) |idx| {
        try std.testing.expectError(error.RuleIndexOverflow, key.response("example.test", 1, 1, null, "local", idx, query, .stream));
    }
}
