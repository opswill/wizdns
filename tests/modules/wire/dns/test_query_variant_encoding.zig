// Verifies canonical DNS request variation used by cache keys.

const std = @import("std");
const wizdns = @import("wizdns");

const buildDnsQuery = @import("../../../support/dns/dns_helpers.zig").buildDnsQuery;

fn buildEdnsQuery(allocator: std.mem.Allocator, udp_size: u16, options: []const u8) ![]u8 {
    const query = try buildDnsQuery(allocator, 1, "variant.example", 1);
    defer allocator.free(query);
    const packet = try allocator.alloc(u8, query.len + 11 + options.len);
    @memcpy(packet[0..query.len], query);
    std.mem.writeInt(u16, packet[10..12], 1, .big);
    var pos = query.len;
    packet[pos] = 0;
    pos += 1;
    std.mem.writeInt(u16, packet[pos..][0..2], 41, .big);
    std.mem.writeInt(u16, packet[pos + 2 ..][0..2], udp_size, .big);
    std.mem.writeInt(u32, packet[pos + 4 ..][0..4], 0, .big);
    std.mem.writeInt(u16, packet[pos + 8 ..][0..2], @intCast(options.len), .big);
    @memcpy(packet[pos + 10 ..], options);
    return packet;
}

test "wire.query_variant: ignores padding and normalizes UDP floor" {
    const allocator = std.testing.allocator;
    const a = try buildEdnsQuery(allocator, 100, &.{ 0, 12, 0, 2, 1, 2 });
    defer allocator.free(a);
    const b = try buildEdnsQuery(allocator, 512, &.{ 0, 12, 0, 3, 9, 8, 7 });
    defer allocator.free(b);
    var a_buf: [256]u8 = undefined;
    var b_buf: [256]u8 = undefined;
    const a_variant = try wizdns.wire.dns.query_variant.encode(a, .datagram, &a_buf);
    const b_variant = try wizdns.wire.dns.query_variant.encode(b, .datagram, &b_buf);
    try std.testing.expectEqualSlices(u8, a_variant, b_variant);

    const unpadded = try buildEdnsQuery(allocator, 512, &.{});
    defer allocator.free(unpadded);
    var unpadded_buf: [256]u8 = undefined;
    const unpadded_variant = try wizdns.wire.dns.query_variant.encode(unpadded, .datagram, &unpadded_buf);
    try std.testing.expect(!std.mem.eql(u8, a_variant, unpadded_variant));
}

test "wire.query_variant: scopes cookie presence but ignores cookie value" {
    const allocator = std.testing.allocator;
    const cookie_a = try buildEdnsQuery(allocator, 1232, &.{ 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 });
    defer allocator.free(cookie_a);
    const cookie_b = try buildEdnsQuery(allocator, 1232, &.{ 0, 10, 0, 8, 8, 7, 6, 5, 4, 3, 2, 1 });
    defer allocator.free(cookie_b);
    const no_cookie = try buildEdnsQuery(allocator, 1232, &.{});
    defer allocator.free(no_cookie);

    var a_buf: [256]u8 = undefined;
    var b_buf: [256]u8 = undefined;
    var no_cookie_buf: [256]u8 = undefined;
    const a_variant = try wizdns.wire.dns.query_variant.encode(cookie_a, .datagram, &a_buf);
    const b_variant = try wizdns.wire.dns.query_variant.encode(cookie_b, .datagram, &b_buf);
    const no_cookie_variant = try wizdns.wire.dns.query_variant.encode(no_cookie, .datagram, &no_cookie_buf);
    try std.testing.expectEqualSlices(u8, a_variant, b_variant);
    try std.testing.expect(!std.mem.eql(u8, a_variant, no_cookie_variant));
}

test "wire.query_variant: scopes request rcode" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "variant.example", 1);
    defer allocator.free(query);
    const changed = try allocator.dupe(u8, query);
    defer allocator.free(changed);
    changed[3] |= 2;

    var query_buf: [256]u8 = undefined;
    var changed_buf: [256]u8 = undefined;
    const query_variant = try wizdns.wire.dns.query_variant.encode(query, .datagram, &query_buf);
    const changed_variant = try wizdns.wire.dns.query_variant.encode(changed, .datagram, &changed_buf);
    try std.testing.expect(!std.mem.eql(u8, query_variant, changed_variant));
}

test "wire.query_variant: rejects nonstandard query sections" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 1, "variant.example", 1);
    defer allocator.free(query);

    const trailing = try allocator.alloc(u8, query.len + 1);
    defer allocator.free(trailing);
    @memcpy(trailing[0..query.len], query);
    trailing[query.len] = 0;
    var out: [256]u8 = undefined;
    try std.testing.expectError(error.TrailingQueryData, wizdns.wire.dns.query_variant.encode(trailing, .datagram, &out));

    const additional = try allocator.alloc(u8, query.len + 11);
    defer allocator.free(additional);
    @memcpy(additional[0..query.len], query);
    std.mem.writeInt(u16, additional[10..12], 1, .big);
    var pos = query.len;
    additional[pos] = 0;
    pos += 1;
    std.mem.writeInt(u16, additional[pos..][0..2], 250, .big);
    std.mem.writeInt(u16, additional[pos + 2 ..][0..2], 255, .big);
    std.mem.writeInt(u32, additional[pos + 4 ..][0..4], 0, .big);
    std.mem.writeInt(u16, additional[pos + 8 ..][0..2], 0, .big);
    try std.testing.expectError(error.UnsupportedAdditionalRecord, wizdns.wire.dns.query_variant.encode(additional, .datagram, &out));

    const answer = try allocator.dupe(u8, query);
    defer allocator.free(answer);
    std.mem.writeInt(u16, answer[6..8], 1, .big);
    try std.testing.expectError(error.UnsupportedQuerySection, wizdns.wire.dns.query_variant.encode(answer, .datagram, &out));
}

test "wire.query_variant: canonicalizes ECS host bits and preserves unknown options" {
    const allocator = std.testing.allocator;
    const ecs_a = try buildEdnsQuery(allocator, 1232, &.{ 0, 8, 0, 8, 0, 1, 25, 0, 192, 0, 2, 0x81 });
    defer allocator.free(ecs_a);
    const ecs_b = try buildEdnsQuery(allocator, 1232, &.{ 0, 8, 0, 8, 0, 1, 25, 0, 192, 0, 2, 0xff });
    defer allocator.free(ecs_b);
    const unknown = try buildEdnsQuery(allocator, 1232, &.{ 0xfd, 0xe8, 0, 1, 1 });
    defer allocator.free(unknown);
    const changed_unknown = try buildEdnsQuery(allocator, 1232, &.{ 0xfd, 0xe8, 0, 1, 2 });
    defer allocator.free(changed_unknown);
    const no_options = try buildEdnsQuery(allocator, 1232, &.{});
    defer allocator.free(no_options);
    var a_buf: [256]u8 = undefined;
    var b_buf: [256]u8 = undefined;
    var unknown_buf: [256]u8 = undefined;
    const a_variant = try wizdns.wire.dns.query_variant.encode(ecs_a, .datagram, &a_buf);
    const b_variant = try wizdns.wire.dns.query_variant.encode(ecs_b, .datagram, &b_buf);
    const unknown_variant = try wizdns.wire.dns.query_variant.encode(unknown, .datagram, &unknown_buf);
    try std.testing.expectEqualSlices(u8, a_variant, b_variant);
    try std.testing.expect(!std.mem.eql(u8, a_variant, unknown_variant));
    const changed_variant = try wizdns.wire.dns.query_variant.encode(changed_unknown, .datagram, &a_buf);
    const empty_variant = try wizdns.wire.dns.query_variant.encode(no_options, .datagram, &b_buf);
    try std.testing.expect(!std.mem.eql(u8, unknown_variant, changed_variant));
    try std.testing.expect(!std.mem.eql(u8, unknown_variant, empty_variant));
}

test "wire.query_variant: rejects malformed ECS without trapping" {
    const allocator = std.testing.allocator;
    const malformed = try buildEdnsQuery(allocator, 1232, &.{ 0, 8, 0, 4, 0, 1, 255, 0 });
    defer allocator.free(malformed);

    var out: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidPrefixLength, wizdns.wire.dns.query_variant.encode(malformed, .datagram, &out));
}

test "wire.query_variant: rejects non-root OPT owner" {
    const allocator = std.testing.allocator;
    const valid = try buildEdnsQuery(allocator, 1232, &.{});
    defer allocator.free(valid);

    const root_pos = valid.len - 11;
    const invalid = try allocator.alloc(u8, valid.len + 1);
    defer allocator.free(invalid);
    @memcpy(invalid[0..root_pos], valid[0..root_pos]);
    invalid[root_pos] = 0xc0;
    invalid[root_pos + 1] = 0x0c;
    @memcpy(invalid[root_pos + 2 ..], valid[root_pos + 1 ..]);

    var out: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidEdnsOptName, wizdns.wire.dns.query_variant.encode(invalid, .datagram, &out));
}

test "wire.query_variant: compact headers and presence-only options keep exact key bytes" {
    const a = std.testing.allocator;
    const variant = wizdns.wire.dns.query_variant;
    const query = try buildEdnsQuery(a, 1232, &.{ 0, 10, 0, 1, 42, 0, 12, 0, 0, 0, 12, 0, 0 });
    defer a.free(query);
    const expected = [_]u8{ 2, 1, 0, 0, 1, 0, 0, 0, 0, 4, 208, 0, 12, 0, 0, 0, 10, 0, 0 };
    var buf: [expected.len]u8 = undefined;
    for (0..buf.len) |n| try std.testing.expectError(error.WriteFailed, variant.encode(query, .datagram, buf[0..n]));
    try std.testing.expectEqualSlices(u8, &expected, try variant.encode(query, .datagram, &buf));
    const mixed = try buildEdnsQuery(a, 1232, &.{ 0, 12, 0, 0, 0xfd, 0x01, 0, 1, 42, 0, 10, 0, 1, 42 });
    defer a.free(mixed);
    var full: [24]u8 = undefined;
    try std.testing.expectEqualSlices(u8, expected[0..11] ++ &[_]u8{ 0xfd, 0x01, 0, 1, 42 } ++ expected[11..], try variant.encode(mixed, .datagram, &full));
}
