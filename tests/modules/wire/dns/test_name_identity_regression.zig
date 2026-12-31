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

test "wire.dns: cache variants reject ambiguous textual names" {
    const query = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', '.', 'b', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 };
    var ordinary = query;
    ordinary[12] = 1;
    ordinary[14] = 1;
    var variant: [256]u8 = undefined;
    for ([_]dns.query_variant.TransportProfile{ .datagram, .stream }) |transport| {
        try std.testing.expectError(error.UncacheableQueryName, dns.query_variant.encode(&query, transport, &variant));
        _ = try dns.query_variant.encode(&ordinary, transport, &variant);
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
    for (0..2) |_| try std.testing.expectEqualStrings("A\\046B.\\092046", try dns.reconstructNameInto(&packet, &pos, &buf));
    try std.testing.expectEqual(packet.len, pos);
    var literal: [dns.name.MAX_WIRE_BYTES]u8 = undefined;
    try std.testing.expect(dns.name.literalLabels("A\\046B.com", &literal) == null);
    try std.testing.expectEqualStrings("A\\046B.com", dns.name.literalLabels("A\\092046B.com", &literal).?);
    const label = [_]u8{63} ++ @as([63]u8, @splat('.'));
    const longest = prefix ++ label ++ label ++ label ++ [_]u8{61} ++ @as([61]u8, @splat('.')) ++ [_]u8{0};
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
        .{ .name = "a\\046b", .rtype = .A, .ttl = 30, .rdata = .{ .A = .{ 192, 0, 2, 2 } } },
    }, &.{}, &.{}, a);
    defer a.free(response);
    var pos: usize = query.len;
    const implicit = try dns.parseResourceRecord(response, &pos, a);
    defer a.free(implicit.name);
    const explicit = try dns.parseResourceRecord(response, &pos, a);
    defer a.free(explicit.name);
    try std.testing.expectEqualStrings("a\\046b", implicit.name);
    try std.testing.expectEqualStrings("a\\092046b", explicit.name);
    try std.testing.expectEqual(response.len, pos);
}
