// Verifies cache-specific DNS packet classification and TTL metadata.

const std = @import("std");
const wizdns = @import("wizdns");

const cache_packet = wizdns.wire.dns.cache_packet;
const dns_helpers = @import("../../../support/dns/dns_helpers.zig");
const buildDnsQuery = dns_helpers.buildDnsQuery;
const buildAResponse = dns_helpers.buildAResponse;

fn buildSoaResponse(allocator: std.mem.Allocator, query: []const u8, rcode: u4, minimum: u32) ![]u8 {
    const response = try allocator.alloc(u8, query.len + 36);
    @memcpy(response[0..query.len], query);
    std.mem.writeInt(u16, response[2..4], 0x8180 | @as(u16, rcode), .big);
    std.mem.writeInt(u16, response[6..8], 0, .big);
    std.mem.writeInt(u16, response[8..10], 1, .big);
    var pos = query.len;
    response[pos] = 0xc0;
    response[pos + 1] = 0x0c;
    pos += 2;
    std.mem.writeInt(u16, response[pos..][0..2], 6, .big);
    std.mem.writeInt(u16, response[pos + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[pos + 4 ..][0..4], 120, .big);
    std.mem.writeInt(u16, response[pos + 8 ..][0..2], 24, .big);
    pos += 10;
    response[pos] = 0xc0;
    response[pos + 1] = 0x0c;
    response[pos + 2] = 0xc0;
    response[pos + 3] = 0x0c;
    pos += 4;
    for (0..4) |_| {
        std.mem.writeInt(u32, response[pos..][0..4], 1, .big);
        pos += 4;
    }
    std.mem.writeInt(u32, response[pos..][0..4], minimum, .big);
    return response;
}

fn buildCnameSoaResponse(allocator: std.mem.Allocator, query: []const u8, cname_ttl: u32, soa_minimum: u32) ![]u8 {
    const base = try buildSoaResponse(allocator, query, 3, soa_minimum);
    defer allocator.free(base);
    const cname = "\x06target\x07example\x00";
    const rr_len = 12 + cname.len;
    const response = try allocator.alloc(u8, base.len + rr_len);
    @memcpy(response[0..query.len], base[0..query.len]);
    std.mem.writeInt(u16, response[6..8], 1, .big);

    var pos = query.len;
    response[pos..][0..2].* = .{ 0xc0, 0x0c };
    std.mem.writeInt(u16, response[pos + 2 ..][0..2], 5, .big);
    std.mem.writeInt(u16, response[pos + 4 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[pos + 6 ..][0..4], cname_ttl, .big);
    std.mem.writeInt(u16, response[pos + 10 ..][0..2], cname.len, .big);
    @memcpy(response[pos + 12 ..][0..cname.len], cname);
    pos += rr_len;
    @memcpy(response[pos..], base[query.len..]);
    return response;
}

fn buildReferral(allocator: std.mem.Allocator, query: []const u8) ![]u8 {
    const response = try allocator.alloc(u8, query.len + 14);
    @memcpy(response[0..query.len], query);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 0, .big);
    std.mem.writeInt(u16, response[8..10], 1, .big);
    var pos = query.len;
    response[pos] = 0xc0;
    response[pos + 1] = 0x0c;
    pos += 2;
    std.mem.writeInt(u16, response[pos..][0..2], 2, .big);
    std.mem.writeInt(u16, response[pos + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[pos + 4 ..][0..4], 120, .big);
    std.mem.writeInt(u16, response[pos + 8 ..][0..2], 2, .big);
    response[pos + 10 ..][0..2].* = .{ 0xc0, 0x0c };
    return response;
}

fn buildOversizedSoaNameResponse(allocator: std.mem.Allocator, query: []const u8) ![]u8 {
    const rdata_len = 4 * 64 + 1 + 1 + 20;
    const response = try allocator.alloc(u8, query.len + 12 + rdata_len);
    @memcpy(response[0..query.len], query);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 0, .big);
    std.mem.writeInt(u16, response[8..10], 1, .big);

    var pos = query.len;
    response[pos..][0..2].* = .{ 0xc0, 0x0c };
    pos += 2;
    std.mem.writeInt(u16, response[pos..][0..2], 6, .big);
    std.mem.writeInt(u16, response[pos + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[pos + 4 ..][0..4], 120, .big);
    std.mem.writeInt(u16, response[pos + 8 ..][0..2], rdata_len, .big);
    pos += 10;

    for (0..4) |_| {
        response[pos] = 63;
        @memset(response[pos + 1 .. pos + 64], 'a');
        pos += 64;
    }
    response[pos] = 0;
    response[pos + 1] = 0;
    pos += 2;
    @memset(response[pos .. pos + 20], 0);
    return response;
}

test "wire.cache_packet: positive response records explicit TTL offsets" {
    var offsets: cache_packet.TtlOffsets = undefined;
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "scan.example", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 120);
    defer allocator.free(response);

    const analysis = try cache_packet.analyze(response, 1, 300, null, &offsets);
    try std.testing.expectEqual(.positive, analysis.classification);
    try std.testing.expectEqual(@as(usize, 1), analysis.ttl_offsets.len);
    try std.testing.expectEqual(@as(u32, 120), analysis.lifetime);

    var fields: [1]cache_packet.TtlField = undefined;
    analysis.fillTtls(response, 0, 0, &fields);
    try std.testing.expectEqual(@as(u16, @intCast(query.len + 6)), fields[0].offset);
    try std.testing.expectEqual(@as(u32, 120), fields[0].effective_ttl);
    var copy = try allocator.dupe(u8, response);
    defer allocator.free(copy);
    cache_packet.patchTtls(copy, &fields, 20, null);
    try std.testing.expectEqual(@as(u32, 100), std.mem.readInt(u32, copy[fields[0].offset..][0..4], .big));
}

test "wire.cache_packet: distinguishes RFC 2308 negative responses from referrals" {
    var offsets: cache_packet.TtlOffsets = undefined;
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "negative.example", 1);
    defer allocator.free(query);
    const nxdomain = try buildSoaResponse(allocator, query, 3, 60);
    defer allocator.free(nxdomain);
    const nodata = try buildSoaResponse(allocator, query, 0, 45);
    defer allocator.free(nodata);
    const referral = try buildReferral(allocator, query);
    defer allocator.free(referral);

    for ([_][]const u8{ nxdomain, nodata }) |packet| {
        const edited = try wizdns.wire.dns.builder.modifyRecords(packet, null, 0, allocator);
        defer allocator.free(edited);
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, edited[query.len + 6 ..][0..4], .big));
        try std.testing.expectEqualSlices(u8, packet[query.len + 10 ..], edited[query.len + 10 ..]);
        try std.testing.expectError(error.ZeroLifetime, cache_packet.analyze(edited, 1, 300, null, &offsets));
    }
    const nx = try cache_packet.analyze(nxdomain, 1, 300, null, &offsets);
    try std.testing.expectEqual(.nxdomain, nx.classification);
    try std.testing.expectEqual(@as(u32, 60), nx.lifetime);
    const no = try cache_packet.analyze(nodata, 1, 300, null, &offsets);
    try std.testing.expectEqual(.nodata, no.classification);
    try std.testing.expectEqual(@as(u32, 45), no.lifetime);
    try std.testing.expectError(error.UncacheableResponse, cache_packet.analyze(referral, 1, 300, null, &offsets));
}

test "wire.cache_packet: complete negative packet expires with its shortest RR" {
    var offsets: cache_packet.TtlOffsets = undefined;
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "alias.example", 1);
    defer allocator.free(query);
    const response = try buildCnameSoaResponse(allocator, query, 10, 60);
    defer allocator.free(response);

    const analysis = try cache_packet.analyze(response, 1, 300, null, &offsets);
    try std.testing.expectEqual(.nxdomain, analysis.classification);
    try std.testing.expectEqual(@as(u32, 10), analysis.lifetime);
}

test "wire.dns: signed alias NODATA matches cache and TTL edits respect the effective RCODE" {
    const dns = wizdns.wire.dns;
    const a = std.testing.allocator;
    const query = try buildDnsQuery(a, 1, "alias.example", 1);
    defer a.free(query);
    const base = try buildCnameSoaResponse(a, query, 10, 60);
    defer a.free(base);
    const sig = "\xc0\x0c\x00\x2e\x00\x01\x00\x00\x00\x3c\x00\x14\x00\x05" ++ @as([18]u8, @splat(0));
    const opt = "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00";
    const soa = base.len - 36;
    const packet = try std.mem.concat(a, u8, &.{ base[0..soa], sig, base[soa..], opt });
    defer a.free(packet);
    packet[3] &= 0xf0;
    packet[7] = 2;
    packet[11] = 1;
    var offsets: cache_packet.TtlOffsets = undefined;
    for ([_]u16{ 1, 5, 255, 1 }, [_]u8{ 0, 0, 0, 1 }) |qt, extended| {
        std.mem.writeInt(u16, packet[query.len - 4 ..][0..2], qt, .big);
        packet[packet.len - 6] = extended;
        const nodata = qt == 1 and extended == 0;
        try std.testing.expectEqual(nodata, dns.response_classify.isNoDataPacket(packet, extended));
        const edited = try dns.builder.modifyRecords(packet, null, 7, a);
        defer a.free(edited);
        const soa_ttl = std.mem.readInt(u32, edited[soa + sig.len + 6 ..][0..4], .big);
        try std.testing.expectEqual(@as(u32, if (nodata) 7 else 120), soa_ttl);
        if (nodata) {
            const result = try cache_packet.analyze(edited, qt, 300, null, &offsets);
            try std.testing.expectEqual(.nodata, result.classification);
            try std.testing.expectEqual(7, result.lifetime);
        }
    }
}

test "wire.cache_packet: cached negative SOA TTL honors the effective lifetime" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "negative-ttl.example", 1);
    defer allocator.free(query);
    for ([_]u4{ 0, 3 }) |rcode| {
        const response = try buildSoaResponse(allocator, query, rcode, 60);
        defer allocator.free(response);
        for ([_]struct { max: u32, negative_max: u32, expected: u32 }{
            .{ .max = 0, .negative_max = 300, .expected = 60 },
            .{ .max = 20, .negative_max = 300, .expected = 20 },
            .{ .max = 0, .negative_max = 15, .expected = 15 },
        }) |case| {
            var options = @import("../../../support/cache_options.zig").make(4, 1024 * 1024);
            options.min_ttl = 300;
            options.max_ttl = case.max;
            options.negative_max_ttl = case.negative_max;
            const cache = try wizdns.cache.packet_store.PacketStore.init(allocator, options);
            defer cache.deinit();
            try std.testing.expect(try cache.store("negative", response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
            const hit = try cache.lookup("negative", query, wizdns.cache.policy_epoch.current(), allocator) orelse return error.TestExpectedCacheHit;
            defer allocator.free(hit.packet);
            const ttl = std.mem.readInt(u32, hit.packet[query.len + 6 ..][0..4], .big);
            try std.testing.expect(ttl > 0 and ttl <= case.expected);
            try std.testing.expectEqual(@as(u32, 120), std.mem.readInt(u32, response[query.len + 6 ..][0..4], .big));
        }
    }
}

test "wire.cache_packet: rejects oversized SOA names through shared wire limits" {
    var offsets: cache_packet.TtlOffsets = undefined;
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "negative.example", 1);
    defer allocator.free(query);
    const response = try buildOversizedSoaNameResponse(allocator, query);
    defer allocator.free(response);

    try std.testing.expectError(error.InvalidSoa, cache_packet.analyze(response, 1, 300, null, &offsets));
}

test "wire.cache_packet: excludes OPT pseudo TTL and rejects TSIG" {
    var offsets: cache_packet.TtlOffsets = undefined;
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "opt.example", 1);
    defer allocator.free(query);
    const base = try buildAResponse(allocator, query, 120);
    defer allocator.free(base);

    const opt = try allocator.alloc(u8, base.len + 11);
    defer allocator.free(opt);
    @memcpy(opt[0..base.len], base);
    std.mem.writeInt(u16, opt[10..12], 1, .big);
    opt[base.len] = 0;
    std.mem.writeInt(u16, opt[base.len + 1 ..][0..2], 41, .big);
    std.mem.writeInt(u16, opt[base.len + 3 ..][0..2], 1232, .big);
    std.mem.writeInt(u32, opt[base.len + 5 ..][0..4], 0x00008000, .big);
    std.mem.writeInt(u16, opt[base.len + 9 ..][0..2], 0, .big);
    const analysis = try cache_packet.analyze(opt, 1, 300, null, &offsets);
    try std.testing.expectEqual(@as(usize, 1), analysis.ttl_offsets.len);

    const cookie = try allocator.alloc(u8, base.len + 23);
    defer allocator.free(cookie);
    @memcpy(cookie[0..base.len], base);
    std.mem.writeInt(u16, cookie[10..12], 1, .big);
    cookie[base.len] = 0;
    std.mem.writeInt(u16, cookie[base.len + 1 ..][0..2], 41, .big);
    std.mem.writeInt(u16, cookie[base.len + 3 ..][0..2], 1232, .big);
    std.mem.writeInt(u32, cookie[base.len + 5 ..][0..4], 0, .big);
    std.mem.writeInt(u16, cookie[base.len + 9 ..][0..2], 12, .big);
    cookie[base.len + 11 ..][0..12].* = .{ 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    try std.testing.expectError(error.UncacheableResponse, cache_packet.analyze(cookie, 1, 300, null, &offsets));
    const validated = try wizdns.wire.dns.response_validation.inspect(cookie, null);
    try std.testing.expectError(error.UncacheableResponse, cache_packet.analyze(cookie, 1, 300, validated.layout, &offsets));

    var tsig = try allocator.alloc(u8, base.len + 11);
    defer allocator.free(tsig);
    @memcpy(tsig[0..base.len], base);
    std.mem.writeInt(u16, tsig[10..12], 1, .big);
    tsig[base.len] = 0;
    std.mem.writeInt(u16, tsig[base.len + 1 ..][0..2], 250, .big);
    std.mem.writeInt(u16, tsig[base.len + 3 ..][0..2], 255, .big);
    std.mem.writeInt(u32, tsig[base.len + 5 ..][0..4], 0, .big);
    std.mem.writeInt(u16, tsig[base.len + 9 ..][0..2], 0, .big);
    try std.testing.expectError(error.AuthenticatedPacket, wizdns.wire.dns.builder.modifyRecords(tsig, null, 60, allocator));
    try std.testing.expectError(error.UncacheableResponse, cache_packet.analyze(tsig, 1, 300, null, &offsets));
}

test "one scan covers a large answer and produces identical TTLs with a validated layout" {
    const a = std.testing.allocator;
    const query = try buildDnsQuery(a, 1, "large.test", 1);
    defer a.free(query);
    const base = try buildAResponse(a, query, 60);
    defer a.free(base);
    const count = 512;
    const packet = try a.alloc(u8, query.len + count * 16);
    defer a.free(packet);
    @memcpy(packet[0..query.len], base[0..query.len]);
    std.mem.writeInt(u16, packet[6..8], count, .big);
    for (0..count) |i| @memcpy(packet[query.len + 16 * i ..][0..16], base[query.len..]);
    const checked = try wizdns.wire.dns.response_validation.inspect(packet, null);
    for ([_]?wizdns.wire.dns.response_validation.Layout{ null, checked.layout }) |layout| {
        var offsets: cache_packet.TtlOffsets = undefined;
        const analysis = try cache_packet.analyze(packet, 1, 300, layout, &offsets);
        var fields: [count]cache_packet.TtlField = undefined;
        analysis.fillTtls(packet, 0, 30, &fields);
        for (fields, 0..) |field, i| {
            try std.testing.expectEqual(query.len + 16 * i + 6, field.offset);
            try std.testing.expectEqual(30, field.effective_ttl);
        }
    }
}
