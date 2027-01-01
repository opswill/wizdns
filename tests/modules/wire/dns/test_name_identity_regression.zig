// DNS name identity preserves label boundaries in response matching and cache eligibility.
const std = @import("std");
const dns = @import("wizdns").wire.dns;

test "wire.dns: compression targets cannot escape into headers or later sections" {
    var packet = [_]u8{
        0,    1,  1, 0, 0,  1, 0, 0,   0, 0, 0, 1,
        0xc0, 18, 0, 1, 0,  1, 1, 'a', 0, 0, 1, 0,
        1,    0,  0, 0, 60, 0, 4, 1,   2, 3, 4,
    };
    for ([_]u8{ 0, 4, 18 }) |target| {
        packet[13] = target;
        var name: [255]u8 = undefined;
        try std.testing.expectError(error.InvalidPointer, dns.parseRequestIntoBuffer(&packet, &name));
        try std.testing.expectError(error.MalformedPacket, dns.buildRejectResponse(&packet, 3, std.testing.allocator));
        var response = packet;
        response[2] |= 0x80;
        try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(&response));
    }
}

test "wire.dns: literal label dots cannot alias ordinary names" {
    const query = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', '.', 'b', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 };
    var response = query;
    response[2] = 0x81;
    try dns.response_validation.validateResponseMatchesQuery(&response, &query);
    response[12] = 1;
    response[14] = 1;
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponseMatchesQuery(&response, &query));
}

test "wire.dns: cache keys preserve wire labels" {
    const query = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', '.', 'b', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 };
    var ordinary = query;
    ordinary[12] = 1;
    ordinary[14] = 1;
    var variant: [256]u8 = undefined;
    for ([_]dns.query_variant.TransportProfile{ .datagram, .stream }) |transport| {
        const first = try @import("../../../support/cache_options.zig").key(null, "local", null, &query, transport);
        @memcpy(variant[0..first.len], first);
        const second = try @import("../../../support/cache_options.zig").key(null, "local", null, &ordinary, transport);
        try std.testing.expect(!std.mem.eql(u8, variant[0..first.len], second));
    }
}

test "wire.dns: response name identity remains case insensitive" {
    const query = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'A', 0, 0, 1, 0, 1 };
    var response = query;
    response[2] = 0x81;
    response[13] = 'a';
    try dns.response_validation.validateResponseMatchesQuery(&response, &query);
}

test "wire.dns: canonical identity accepts compressed questions and root names" {
    const query = [_]u8{ 0, 1, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1, 1, 'a', 0, 0, 1, 0, 1 };
    const compressed = [_]u8{ 0, 1, 0x81, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 'A', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1 };
    try dns.response_validation.validateResponseMatchesQuery(&compressed, &query);
    const root = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 };
    var response = root;
    response[2] = 0x81;
    try dns.response_validation.validateResponseMatchesQuery(&response, &root);
    var variant: [256]u8 = undefined;
    _ = try dns.query_variant.encode(&root, .datagram, &variant);
}

test "wire.dns: address lookup distinguishes literal dots in owners and CNAME targets" {
    const header = [_]u8{ 0, 1, 0x81, 0, 0, 1, 0, 1, 0, 0, 0, 0 };
    const ordinary = [_]u8{ 1, 'a', 1, 'b', 0 };
    const literal = [_]u8{ 3, 'A', '.', 'B', 0 };
    const question = ordinary ++ [_]u8{ 0, 1, 0, 1 };
    const address = [_]u8{ 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 };
    const unrelated = header ++ question ++ literal ++ address;
    try std.testing.expect(try dns.address_query.firstAddressAnswer(std.testing.allocator, &unrelated) == null);

    const cname = [_]u8{ 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 5 } ++ literal;
    var chain = header ++ question ++ cname ++ literal ++ address;
    chain[7] = 2;
    const answer = (try dns.address_query.firstAddressAnswer(std.testing.allocator, &chain)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 1 }, &answer.ipv4);
}

test "wire.dns: removing OPT preserves compressed label bytes and case" {
    const header = [_]u8{ 0, 1, 0x81, 0, 0, 1, 0, 0, 0, 0, 0, 2 };
    const literal = [_]u8{ 3, 'A', '.', 'b', 0 };
    const question = literal ++ [_]u8{ 0, 1, 0, 1 };
    const opt = [_]u8{ 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0 };
    const cname = [_]u8{ 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12 };
    const packet = header ++ question ++ opt ++ cname;
    const result = try dns.modifyEdns(&packet, null, std.testing.allocator);
    defer std.testing.allocator.free(result);

    const expected = literal ++ [_]u8{ 0, 5, 0, 1, 0, 0, 0, 60, 0, 5 } ++ literal;
    try std.testing.expectEqualSlices(u8, &expected, result[header.len + question.len ..]);
    try dns.response_validation.validateResponse(result);
}

test "wire.dns: escaped names preserve separators, compression and wire limits" {
    const prefix = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    const packet = prefix ++ [_]u8{ 3, 'A', '.', 'B', 4, '\\', '0', '4', '6', 0, 192, 12 };
    var buf: [dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    var pos: usize = 12;
    for (0..2) |_| try std.testing.expectEqualStrings("A\\.B.\\\\046", try dns.reconstructNameInto(&packet, &pos, &buf));
    try std.testing.expectEqual(packet.len, pos);
    var wire: [255]u8 = undefined;
    const len = try dns.name.encodeInto(&wire, 0, "A\\046B.\\092046");
    try std.testing.expectEqualSlices(u8, packet[12 .. packet.len - 2], wire[0..len]);
    const label = [_]u8{63} ++ @as([63]u8, @splat(255));
    const longest = prefix ++ label ++ label ++ label ++ [_]u8{61} ++ @as([61]u8, @splat(255)) ++ [_]u8{0};
    pos = 12;
    try std.testing.expectEqual(@as(usize, 250 * 4 + 3), (try dns.reconstructNameInto(&longest, &pos, &buf)).len);
    const excessive = prefix ++ label ++ label ++ label ++ label ++ [_]u8{0};
    pos = 12;
    try std.testing.expectError(error.NameTooLong, dns.reconstructNameInto(&excessive, &pos, &buf));
}

test "wire.dns: reply compresses implicit owners without aliasing explicit literal labels" {
    const a = std.testing.allocator;
    const query = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', '.', 'b', 0, 0, 1, 0, 1 };
    const response = try dns.buildReplyResponse(&query, 0, .{}, &.{
        .{ .name = "", .rtype = .A, .ttl = 30, .rdata = .{ .A = .{ 192, 0, 2, 1 } } },
        .{ .name = "a\\\\046b", .rtype = .A, .ttl = 30, .rdata = .{ .A = .{ 192, 0, 2, 2 } } },
    }, &.{}, &.{}, a);
    defer a.free(response);
    var pos: usize = query.len;
    const implicit = try dns.parseResourceRecord(response, &pos, a);
    defer a.free(implicit.name);
    const explicit = try dns.parseResourceRecord(response, &pos, a);
    defer a.free(explicit.name);
    try std.testing.expectEqualStrings("a\\.b", implicit.name);
    try std.testing.expectEqualStrings("a\\\\046b", explicit.name);
    try std.testing.expectEqual(response.len, pos);
}

test "wire.dns: every label octet round trips and invalid escapes fail" {
    var text: [dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    var wire: [255]u8 = undefined;
    for (0..256) |n| {
        const raw = [_]u8{ 'A', @intCast(n), '0' };
        const len = try dns.name.writeLabel(&text, &raw);
        try std.testing.expectEqual(5, try dns.name.encodeInto(&wire, 0, text[0..len]));
        try std.testing.expectEqualSlices(u8, &raw, wire[1..4]);
    }
    for ([_][]const u8{ "x\\", "x\\1", "x\\01", "x\\2ab", "x\\256", "x..", ".x", "x..y" }) |bad|
        try std.testing.expectError(error.InvalidDomainName, dns.name.encodedWireLength(bad));
    try std.testing.expectEqualStrings("x\\.", try dns.name.canonicalInto("x\\046.", &text));
    try std.testing.expectEqualStrings("x\\\\", try dns.name.canonicalInto("x\\092.", &text));
}
