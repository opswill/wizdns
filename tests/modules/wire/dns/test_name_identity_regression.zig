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
