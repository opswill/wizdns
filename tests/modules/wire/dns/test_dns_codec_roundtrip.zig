// DNS packet codec, builder, rewrite, and size-limit regression tests.

const std = @import("std");
const wizdns = @import("wizdns");

const dns = wizdns.wire.dns;
const resource_types = wizdns.resources.types;

fn buildQuerySingle(allocator: std.mem.Allocator, id: u16, qname: []const u8, qtype: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var header: [dns.framing.HEADER_BYTES]u8 = undefined;
    std.mem.writeInt(u16, header[0..2], id, .big);
    std.mem.writeInt(u16, header[2..4], 0x0100, .big); // RD=1
    std.mem.writeInt(u16, header[4..6], 1, .big);
    std.mem.writeInt(u16, header[6..8], 0, .big);
    std.mem.writeInt(u16, header[8..10], 0, .big);
    std.mem.writeInt(u16, header[10..12], 0, .big);
    try out.appendSlice(allocator, header[0..]);

    var it = std.mem.splitScalar(u8, qname, '.');
    while (it.next()) |label| {
        if (label.len == 0) continue;
        if (label.len > 63) return error.InvalidLabelLength;
        try out.append(allocator, @intCast(label.len));
        try out.appendSlice(allocator, label);
    }
    try out.append(allocator, 0);

    var tail: [4]u8 = undefined;
    std.mem.writeInt(u16, tail[0..2], qtype, .big);
    std.mem.writeInt(u16, tail[2..4], 1, .big);
    try out.appendSlice(allocator, tail[0..]);

    return try out.toOwnedSlice(allocator);
}

fn parseAndDeinitResponseSections(allocator: std.mem.Allocator, response: []const u8) !void {
    var cache = dns.response_sections.Cache.init(allocator);
    defer cache.deinit();
    const header = try dns.parseHeader(response);
    _ = try cache.getSection(.additional, response, header);
    _ = try cache.getSection(.answer, response, header);
    _ = try cache.getSection(.authority, response, header);
}

test "wire.dns: response section cache supports out-of-order access" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0x4455, "example.com", 1);
    defer allocator.free(query);

    const answer = [_]resource_types.ZoneRecord{.{ .name = "example.com", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 192, 0, 2, 1 } } }};
    const authority = [_]resource_types.ZoneRecord{.{ .name = "example.com", .rtype = .NS, .ttl = 60, .rdata = .{ .NS = "ns.example.com" } }};
    const additional = [_]resource_types.ZoneRecord{.{ .name = "ns.example.com", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 192, 0, 2, 53 } } }};
    const response = try dns.buildReplyResponse(query, 0, .{}, &answer, &authority, &additional, allocator);
    defer allocator.free(response);

    var cache = dns.response_sections.Cache.init(allocator);
    defer cache.deinit();
    const header = try dns.parseHeader(response);

    const additional_records = try cache.getSection(.additional, response, header);
    const answer_records = try cache.getSection(.answer, response, header);
    const authority_records = try cache.getSection(.authority, response, header);
    try std.testing.expectEqualStrings("ns.example.com", additional_records[0].name);
    try std.testing.expectEqualStrings("example.com", answer_records[0].name);
    try std.testing.expectEqualStrings("example.com", authority_records[0].name);
    try std.testing.expectEqual(@intFromPtr(answer_records.ptr), @intFromPtr((try cache.getSection(.answer, response, header)).ptr));
    try std.testing.checkAllAllocationFailures(allocator, parseAndDeinitResponseSections, .{response});
}

test "protocol.dns: buildHostsResponse(A) roundtrip via parseResourceRecord/extractIpFromRdata" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x1234, "example.com", 1);
    defer allocator.free(q);

    const resp = try dns.buildHostsResponse(q, &.{ "1.2.3.4", "5.6.7.8" }, 1, allocator);
    defer allocator.free(resp);

    const hdr = try dns.parseHeader(resp);
    try std.testing.expectEqual(@as(u16, 1), hdr.qdcount);
    try std.testing.expectEqual(@as(u16, 2), hdr.ancount);

    var pos: usize = 12;
    const qi = try dns.parseQuery(resp, allocator);
    defer allocator.free(qi.name);
    try std.testing.expectEqualStrings("example.com", qi.name);

    pos = 12;
    const qname = try dns.reconstructName(resp, &pos, allocator);
    defer allocator.free(qname);
    pos += 4;

    const rr1 = try dns.parseResourceRecord(resp, &pos, allocator);
    defer allocator.free(rr1.name);
    try std.testing.expectEqualStrings("example.com", rr1.name);
    try std.testing.expectEqual(@as(u16, 1), rr1.rtype);
    try std.testing.expectEqual(@as(u16, 1), rr1.class);
    try std.testing.expectEqual(@as(u16, 4), rr1.rdlength);

    const ip1 = (try dns.extractIpFromRdata(rr1.rtype, rr1.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip1);
    try std.testing.expectEqualStrings("1.2.3.4", ip1);

    const rr2 = try dns.parseResourceRecord(resp, &pos, allocator);
    defer allocator.free(rr2.name);
    const ip2 = (try dns.extractIpFromRdata(rr2.rtype, rr2.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip2);
    try std.testing.expectEqualStrings("5.6.7.8", ip2);
}

test "protocol.dns: buildHostsResponse(AAAA) rdata bytes match" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x5678, "example.com", 28);
    defer allocator.free(q);

    const resp = try dns.buildHostsResponse(q, &.{"::1"}, 28, allocator);
    defer allocator.free(resp);

    const hdr = try dns.parseHeader(resp);
    try std.testing.expectEqual(@as(u16, 1), hdr.ancount);

    var pos: usize = 12;
    const qname = try dns.reconstructName(resp, &pos, allocator);
    defer allocator.free(qname);
    pos += 4;

    const rr = try dns.parseResourceRecord(resp, &pos, allocator);
    defer allocator.free(rr.name);

    try std.testing.expectEqual(@as(u16, 28), rr.rtype);
    try std.testing.expectEqual(@as(u16, 16), rr.rdlength);

    const ip_text = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip_text);
    try std.testing.expectEqualStrings("::1", ip_text);

    const ip = std.Io.net.IpAddress.parse("::1", 0) catch return error.TestUnexpectedResult;
    const expected: [16]u8 = switch (ip) {
        .ip6 => |a| a.bytes,
        else => return error.TestUnexpectedResult,
    };

    try std.testing.expectEqualSlices(u8, expected[0..], rr.rdata);
}

test "wire.dns: address answer follows the requested address family" {
    const allocator = std.testing.allocator;

    const query = try buildQuerySingle(allocator, 0x5679, "proxy.example", 1);
    defer allocator.free(query);
    const answers = [_]resource_types.ZoneRecord{
        .{ .name = "proxy.example", .rtype = .AAAA, .ttl = 60, .rdata = .{ .AAAA = @splat(0) } },
        .{ .name = "proxy.example", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
    };
    const response = try dns.buildReplyResponse(query, 0, .{}, &answers, &.{}, &.{}, allocator);
    defer allocator.free(response);

    const answer = (try dns.address_query.firstAddressAnswer(allocator, response)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(dns.address_query.AddressAnswer{ .ipv4 = .{ 1, 2, 3, 4 } }, answer);

    var edns_builder = dns.edns.EdnsOptBuilder.init(allocator);
    defer edns_builder.deinit();
    edns_builder.extended_rcode = 1;
    const opt = try edns_builder.build();
    defer opt.deinitOwned(allocator);
    const extended_error = try dns.modifyEdns(response, &opt, allocator);
    defer allocator.free(extended_error);
    try std.testing.expectEqual(@as(u16, 16), try dns.response_validation.validateResponseRcode(extended_error));
    try std.testing.expectEqual(@as(?dns.address_query.AddressAnswer, null), try dns.address_query.firstAddressAnswer(allocator, extended_error));

    const wrong_family_response = try dns.buildReplyResponse(query, 0, .{}, answers[0..1], &.{}, &.{}, allocator);
    defer allocator.free(wrong_family_response);
    try std.testing.expectEqual(@as(?dns.address_query.AddressAnswer, null), try dns.address_query.firstAddressAnswer(allocator, wrong_family_response));
}

test "wire.dns: address answer validates the CNAME chain" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0x5680, "proxy.example", 1);
    defer allocator.free(query);

    const unrelated_answers = [_]resource_types.ZoneRecord{
        .{ .name = "unrelated.example", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
    };
    const unrelated_response = try dns.buildReplyResponse(query, 0, .{}, &unrelated_answers, &.{}, &.{}, allocator);
    defer allocator.free(unrelated_response);
    try std.testing.expectEqual(@as(?dns.address_query.AddressAnswer, null), try dns.address_query.firstAddressAnswer(allocator, unrelated_response));

    const cname_answers = [_]resource_types.ZoneRecord{
        .{ .name = "proxy.example", .rtype = .CNAME, .ttl = 60, .rdata = .{ .CNAME = "target.example" } },
        .{ .name = "target.example", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 5, 6, 7, 8 } } },
    };
    const cname_response = try dns.buildReplyResponse(query, 0, .{}, &cname_answers, &.{}, &.{}, allocator);
    defer allocator.free(cname_response);
    const answer = (try dns.address_query.firstAddressAnswer(allocator, cname_response)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(dns.address_query.AddressAnswer{ .ipv4 = .{ 5, 6, 7, 8 } }, answer);

    const cycle_answers = [_]resource_types.ZoneRecord{
        .{ .name = "proxy.example", .rtype = .CNAME, .ttl = 60, .rdata = .{ .CNAME = "target.example" } },
        .{ .name = "target.example", .rtype = .CNAME, .ttl = 60, .rdata = .{ .CNAME = "proxy.example" } },
    };
    const cycle_response = try dns.buildReplyResponse(query, 0, .{}, &cycle_answers, &.{}, &.{}, allocator);
    defer allocator.free(cycle_response);
    try std.testing.expectError(error.CnameLoop, dns.address_query.firstAddressAnswer(allocator, cycle_response));
}

test "wire.dns: address query enforces DNS name limits" {
    const allocator = std.testing.allocator;
    const max_name = &@as([63]u8, @splat('a')) ++ "." ++ &@as([63]u8, @splat('b')) ++ "." ++ &@as([63]u8, @splat('c')) ++ "." ++ &@as([61]u8, @splat('d'));

    const packet = try dns.address_query.buildQueryPacket(allocator, max_name, 1);
    defer allocator.free(packet);
    try std.testing.expectEqual(dns.framing.HEADER_BYTES + dns.name.MAX_WIRE_BYTES + 4, packet.len);

    const too_long = &@as([63]u8, @splat('a')) ++ "." ++ &@as([63]u8, @splat('b')) ++ "." ++ &@as([63]u8, @splat('c')) ++ "." ++ &@as([62]u8, @splat('d'));
    try std.testing.expectError(error.NameTooLong, dns.address_query.buildQueryPacket(allocator, too_long, 1));
    try std.testing.expectError(error.InvalidDomainName, dns.address_query.buildQueryPacket(allocator, "a..example", 1));
}

test "protocol.dns: extractIpFromRdata(AAAA) uses compressed IPv6 text" {
    const allocator = std.testing.allocator;

    const rdata = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const ip = (try dns.extractIpFromRdata(28, rdata[0..], allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip);

    try std.testing.expectEqualStrings("2001:db8::1", ip);
}

fn firstAnswer(packet: []const u8, allocator: std.mem.Allocator) !dns.DnsResourceRecord {
    var pos: usize = 12;
    const qname = try dns.reconstructName(packet, &pos, allocator);
    defer allocator.free(qname);
    pos += 4;
    return dns.parseResourceRecord(packet, &pos, allocator);
}

test "protocol.dns: response_builder rejects too many records explicitly" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x9001, "count.example", 1);
    defer allocator.free(q);

    const many_ips = try allocator.alloc([]const u8, 65536);
    defer allocator.free(many_ips);
    try std.testing.expectError(error.TooManyResourceRecords, dns.buildHostsResponse(q, many_ips, 1, allocator));

    const many_records = try allocator.alloc(resource_types.ZoneRecord, 65536);
    defer allocator.free(many_records);
    try std.testing.expectError(error.TooManyResourceRecords, dns.buildReplyResponse(q, 0, .{}, many_records, &.{}, &.{}, allocator));
}

test "wire.dns: reply builders enforce question and packet size contracts" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0x9001, "bounds.example", 1);
    defer allocator.free(query);

    const multi_question = try allocator.dupe(u8, query);
    defer allocator.free(multi_question);
    std.mem.writeInt(u16, multi_question[4..6], 2, .big);
    try std.testing.expectError(error.InvalidQuestionCount, dns.buildReplyResponse(multi_question, 0, .{}, &.{}, &.{}, &.{}, allocator));

    const addresses = try allocator.alloc([]const u8, 5000);
    defer allocator.free(addresses);
    @memset(addresses, "1.2.3.4");
    try std.testing.expectError(error.ResponseTooLarge, dns.buildHostsResponse(query, addresses, 1, allocator));
}

test "wire.dns: reply builder splits long TXT into character strings" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0x9002, "txt.example", 16);
    defer allocator.free(query);

    const text = &@as([300]u8, @splat('x'));
    const answers = [_]resource_types.ZoneRecord{.{
        .name = "txt.example",
        .rtype = .TXT,
        .ttl = 60,
        .rdata = .{ .TXT = text },
    }};
    const response = try dns.buildReplyResponse(query, 0, .{}, &answers, &.{}, &.{}, allocator);
    defer allocator.free(response);

    const rr = try firstAnswer(response, allocator);
    defer allocator.free(rr.name);
    try std.testing.expectEqual(@as(u16, 302), rr.rdlength);
    try std.testing.expectEqual(@as(u8, 255), rr.rdata[0]);
    try std.testing.expectEqual(@as(u8, 45), rr.rdata[256]);

    const decoded = (try dns.extractTextFromRdata(&rr, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(decoded);
    try std.testing.expectEqualStrings(text, decoded);
}

test "protocol.dns: response_builder rejects overlong record names" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x9002, "name.example", 1);
    defer allocator.free(q);

    const long_label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const answer = [_]resource_types.ZoneRecord{
        .{ .name = long_label, .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
    };

    try std.testing.expectError(error.LabelTooLong, dns.buildReplyResponse(q, 0, .{}, answer[0..], &.{}, &.{}, allocator));
}

test "protocol.dns: modifyRdata can update IPv6 and TTL" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x9003, "v6.example", 28);
    defer allocator.free(q);
    const resp = try dns.buildHostsResponse(q, &.{"2001:db8::1"}, 28, allocator);
    defer allocator.free(resp);

    const modified = try dns.builder.modifyRdata(resp, 28, null, &.{"2001:db8::42"}, 42, allocator);
    defer allocator.free(modified);

    const rr = try firstAnswer(modified, allocator);
    defer allocator.free(rr.name);
    try std.testing.expectEqual(@as(u16, 28), rr.rtype);
    try std.testing.expectEqual(@as(u32, 42), rr.ttl);

    const ip_text = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip_text);
    try std.testing.expectEqualStrings("2001:db8::42", ip_text);
}

test "protocol.dns: modifyRdata selects replacements by address family" {
    const allocator = std.testing.allocator;
    const q = try buildQuerySingle(allocator, 0x9003, "mixed.example", 255);
    defer allocator.free(q);
    const answers = [_]resource_types.ZoneRecord{
        .{ .name = "mixed.example", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
        .{ .name = "mixed.example", .rtype = .AAAA, .ttl = 60, .rdata = .{ .AAAA = @splat(0) } },
    };
    const resp = try dns.buildReplyResponse(q, 0, .{}, &answers, &.{}, &.{}, allocator);
    defer allocator.free(resp);

    const modified = try dns.builder.modifyRdata(resp, null, null, &.{ "5.6.7.8", "2001:db8::42" }, 42, allocator);
    defer allocator.free(modified);

    var pos: usize = 12;
    const qname = try dns.reconstructName(modified, &pos, allocator);
    defer allocator.free(qname);
    pos += 4;

    const a = try dns.parseResourceRecord(modified, &pos, allocator);
    defer allocator.free(a.name);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, a.rdata);
    try std.testing.expectEqual(@as(u32, 42), a.ttl);

    const aaaa = try dns.parseResourceRecord(modified, &pos, allocator);
    defer allocator.free(aaaa.name);
    const expected_v6 = try std.Io.net.IpAddress.parse("2001:db8::42", 0);
    try std.testing.expectEqualSlices(u8, &expected_v6.ip6.bytes, aaaa.rdata);
    try std.testing.expectEqual(@as(u32, 42), aaaa.ttl);
}

test "protocol.dns: modifyRdata can update TTL without replacing the address" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x9004, "ttl.example", 1);
    defer allocator.free(q);
    const resp = try dns.buildHostsResponse(q, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(resp);

    const modified = try dns.builder.modifyRdata(resp, 1, null, null, 7, allocator);
    defer allocator.free(modified);

    const rr = try firstAnswer(modified, allocator);
    defer allocator.free(rr.name);
    try std.testing.expectEqual(@as(u32, 7), rr.ttl);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, rr.rdata);
}

test "protocol.dns: modifyRdata rejects malformed address length" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x9004, "invalid-address.example", 1);
    defer allocator.free(q);
    const resp = try dns.buildHostsResponse(q, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(resp);

    var pos = try dns.wire_scan.questionSectionEnd(resp, 1);
    const rr = try dns.wire_scan.scanResourceRecord(resp, &pos);
    std.mem.writeInt(u16, resp[rr.rdata_start - 2 ..][0..2], 3, .big);

    try std.testing.expectError(error.InvalidRdataLength, dns.builder.modifyRdata(resp, 1, null, &.{"9.9.9.9"}, null, allocator));
}

test "protocol.dns: modifyRdata honors match_addrs list" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x9004, "match.example", 1);
    defer allocator.free(q);
    const resp = try dns.buildHostsResponse(q, &.{ "1.2.3.4", "5.6.7.8" }, 1, allocator);
    defer allocator.free(resp);

    const modified = try dns.builder.modifyRdata(resp, 1, &.{"5.6.7.8"}, &.{"9.9.9.9"}, 99, allocator);
    defer allocator.free(modified);

    var pos: usize = 12;
    const qname = try dns.reconstructName(modified, &pos, allocator);
    defer allocator.free(qname);
    pos += 4;

    const rr1 = try dns.parseResourceRecord(modified, &pos, allocator);
    defer allocator.free(rr1.name);
    const ip1 = (try dns.extractIpFromRdata(rr1.rtype, rr1.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip1);
    try std.testing.expectEqualStrings("1.2.3.4", ip1);
    try std.testing.expectEqual(@as(u32, 600), rr1.ttl);

    const rr2 = try dns.parseResourceRecord(modified, &pos, allocator);
    defer allocator.free(rr2.name);
    const ip2 = (try dns.extractIpFromRdata(rr2.rtype, rr2.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip2);
    try std.testing.expectEqualStrings("9.9.9.9", ip2);
    try std.testing.expectEqual(@as(u32, 99), rr2.ttl);
}

test "protocol.dns: modifyRdata leaves nonmatching addresses unchanged" {
    const allocator = std.testing.allocator;

    const q = try buildQuerySingle(allocator, 0x9005, "nomatch.example", 1);
    defer allocator.free(q);
    const resp = try dns.buildHostsResponse(q, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(resp);

    const modified = try dns.builder.modifyRdata(resp, 1, &.{"8.8.8.8"}, &.{"9.9.9.9"}, 99, allocator);
    defer allocator.free(modified);
    try std.testing.expectEqualSlices(u8, resp, modified);

    const rr = try firstAnswer(modified, allocator);
    defer allocator.free(rr.name);
    const ip = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip);
    try std.testing.expectEqualStrings("1.2.3.4", ip);
    try std.testing.expectEqual(@as(u32, 600), rr.ttl);
}

test "wire.dns: singleton sections need no heap and multi-record spill rolls back" {
    const a = std.testing.allocator;
    const query = try buildQuerySingle(a, 7, "a.long.owner.example.test", 1);
    defer a.free(query);
    const single = try dns.buildHostsResponseWithOptions(query, &.{"192.0.2.1"}, 1, .{}, 60, a);
    defer a.free(single);
    var empty = std.heap.FixedBufferAllocator.init(&.{});
    try parseAndDeinitResponseSections(empty.allocator(), single);

    const ips: [32][]const u8 = @splat("192.0.2.2");
    const many = try dns.buildHostsResponseWithOptions(query, &ips, 1, .{}, 60, a);
    defer a.free(many);
    try std.testing.checkAllAllocationFailures(a, parseAndDeinitResponseSections, .{many});
    var cache = dns.response_sections.Cache.init(a);
    defer cache.deinit();
    for ([_][]const u8{ many, single, many }) |response| {
        const header = try dns.parseHeader(response);
        try std.testing.expect(try dns.edns.parser.parseViewWithOffsets(response, null, &cache.offsets) == null);
        try std.testing.expectEqual(query.len, cache.offsets[0].?);
        try std.testing.expectEqual(response.len, cache.offsets[1].?);
        try std.testing.expectEqual(response.len, cache.offsets[2].?);
        const answers = try cache.getSection(.answer, response, header);
        try std.testing.expectEqual(header.ancount, answers.len);
        for (answers) |rr| try std.testing.expectEqualStrings("a.long.owner.example.test", rr.name);
        cache.reset();
    }
}
