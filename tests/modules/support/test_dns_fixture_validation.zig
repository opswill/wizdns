// DNS fixtures use production name encoding and reject malformed packets before asserting answers.
const std = @import("std");
const dns = @import("wizdns").wire.dns;
const helpers = @import("../../support/dns/dns_helpers.zig");
const answers = @import("../../support/asserts/dns_packet_asserts.zig");

test "support: DNS query fixtures retain root trailing-dot identity and wire name limits" {
    const allocator = std.testing.allocator;
    const Case = struct { name: []const u8, expected: []const u8 };
    for ([_]Case{
        .{ .name = "", .expected = "." },
        .{ .name = ".", .expected = "." },
        .{ .name = "ExAmPlE.test.", .expected = "ExAmPlE.test" },
    }) |case| {
        const packet = try helpers.buildDnsQuery(allocator, 0xABCD, case.name, 28);
        defer allocator.free(packet);
        const header = try dns.parseHeader(packet);
        try std.testing.expectEqual(@as(u16, 0xABCD), header.id);
        try std.testing.expectEqual(@as(u1, 1), header.rd);
        try std.testing.expectEqual(@as(u16, 1), header.qdcount);
        const question = try dns.parseQuery(packet, allocator);
        defer allocator.free(question.name);
        try std.testing.expectEqualStrings(case.expected, question.name);
        try std.testing.expectEqual(@as(u16, 28), question.qtype);
        try std.testing.expectEqual(@as(u16, 1), question.class);
    }
    for ([_][]const u8{ ".test", "a..test", "a.test.." }) |name| {
        try std.testing.expectError(error.InvalidDomainName, helpers.buildDnsQuery(allocator, 1, name, 1));
    }
    try std.testing.expectError(error.LabelTooLong, helpers.buildDnsQuery(allocator, 1, &@as([64]u8, @splat('a')), 1));
    const label: [63]u8 = @splat('a');
    const too_long = label ++ "." ++ label ++ "." ++ label ++ "." ++ label;
    try std.testing.expectError(error.NameTooLong, helpers.buildDnsQuery(allocator, 1, too_long, 1));
    const short_label: [61]u8 = @splat('d');
    const maximal = label ++ "." ++ label ++ "." ++ label ++ "." ++ short_label;
    const packet = try helpers.buildDnsQuery(allocator, 1, maximal, 1);
    defer allocator.free(packet);
    try std.testing.expectEqual(dns.framing.HEADER_BYTES + dns.name.MAX_WIRE_BYTES + 4, packet.len);
}

test "support: DNS answer fixtures reject query flags and trailing wire data" {
    const allocator = std.testing.allocator;
    const query = try helpers.buildDnsQuery(allocator, 7, "answer.fixture.test", 1);
    defer allocator.free(query);
    const packet = try dns.buildHostsResponse(query, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(packet);
    try answers.expectSingleAAnswer(packet, "answer.fixture.test", "1.2.3.4", 600);
    var info = try answers.extractSingleAnswerInfo(packet, allocator);
    defer info.deinit(allocator);
    try std.testing.expectEqualStrings("1.2.3.4", info.ip);

    packet[2] &= 0x7f;
    try std.testing.expectError(error.InvalidDnsResponse, answers.expectSingleAAnswer(packet, "answer.fixture.test", "1.2.3.4", 600));
    try std.testing.expectError(error.InvalidDnsResponse, answers.extractSingleAnswerIp(packet, allocator));
    try std.testing.expectError(error.InvalidDnsResponse, answers.extractSingleAnswerInfo(packet, allocator));
    packet[2] |= 0x80;
    const trailing = try std.mem.concat(allocator, u8, &.{ packet, "extra" });
    defer allocator.free(trailing);
    try std.testing.expectError(error.InvalidDnsResponse, answers.expectSingleAAnswer(trailing, "answer.fixture.test", "1.2.3.4", 600));
    try std.testing.expectError(error.InvalidDnsResponse, answers.extractSingleAnswerIp(trailing, allocator));
    try std.testing.expectError(error.InvalidDnsResponse, answers.extractSingleAnswerInfo(trailing, allocator));
}
