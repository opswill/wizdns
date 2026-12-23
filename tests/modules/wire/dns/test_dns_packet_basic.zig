// Wire dns packet basic tests.

const std = @import("std");
const wizdns = @import("wizdns");

const dns = wizdns.wire.dns;

fn buildQueryTwoQuestionsCompressed(allocator: std.mem.Allocator) !struct {
    packet: []u8,
    second_name_offset: usize,
} {
    // First question: example.com.
    // The second question points back to example.com.
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var header: [12]u8 = undefined;
    std.mem.writeInt(u16, header[0..2], 0x1234, .big);
    std.mem.writeInt(u16, header[2..4], 0x0100, .big); // RD=1
    std.mem.writeInt(u16, header[4..6], 2, .big); // QDCOUNT
    std.mem.writeInt(u16, header[6..8], 0, .big);
    std.mem.writeInt(u16, header[8..10], 0, .big);
    std.mem.writeInt(u16, header[10..12], 0, .big);
    try out.appendSlice(allocator, header[0..]);

    // Q1 name: example.com
    try out.append(allocator, 7);
    try out.appendSlice(allocator, "example");
    try out.append(allocator, 3);
    try out.appendSlice(allocator, "com");
    try out.append(allocator, 0);

    var qtail: [4]u8 = undefined;
    std.mem.writeInt(u16, qtail[0..2], 1, .big); // QTYPE=A
    std.mem.writeInt(u16, qtail[2..4], 1, .big); // QCLASS=IN
    try out.appendSlice(allocator, qtail[0..]);

    const second_name_offset = out.items.len;

    // Q2 name: www + pointer to 0x000c (12)
    try out.append(allocator, 3);
    try out.appendSlice(allocator, "www");
    var ptr: [2]u8 = undefined;
    std.mem.writeInt(u16, ptr[0..2], 0xC00C, .big);
    try out.appendSlice(allocator, ptr[0..]);
    try out.appendSlice(allocator, qtail[0..]);

    return .{ .packet = try out.toOwnedSlice(allocator), .second_name_offset = second_name_offset };
}

fn buildQuerySingle(allocator: std.mem.Allocator, id: u16, qname: []const u8, qtype: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var header: [12]u8 = undefined;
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

fn appendOptRecord(out: *std.ArrayList(u8), allocator: std.mem.Allocator, owner: []const u8, rdata: []const u8) !void {
    try out.appendSlice(allocator, owner);
    var fixed: [10]u8 = undefined;
    std.mem.writeInt(u16, fixed[0..2], 41, .big);
    std.mem.writeInt(u16, fixed[2..4], 1232, .big);
    std.mem.writeInt(u32, fixed[4..8], 0, .big);
    std.mem.writeInt(u16, fixed[8..10], @intCast(rdata.len), .big);
    try out.appendSlice(allocator, &fixed);
    try out.appendSlice(allocator, rdata);
}

fn appendAnswerRecord(out: *std.ArrayList(u8), allocator: std.mem.Allocator, rtype: u16, rdata: []const u8) !void {
    try out.appendSlice(allocator, &.{ 0xc0, 0x0c });
    var fixed: [10]u8 = undefined;
    std.mem.writeInt(u16, fixed[0..2], rtype, .big);
    std.mem.writeInt(u16, fixed[2..4], 1, .big);
    std.mem.writeInt(u32, fixed[4..8], 60, .big);
    std.mem.writeInt(u16, fixed[8..10], @intCast(rdata.len), .big);
    try out.appendSlice(allocator, &fixed);
    try out.appendSlice(allocator, rdata);
}

test "protocol.dns: parseQuery + reconstructName supports compression pointer" {
    const allocator = std.testing.allocator;

    const built = try buildQueryTwoQuestionsCompressed(allocator);
    defer allocator.free(built.packet);

    const header = try dns.parseHeader(built.packet);
    try std.testing.expectEqual(@as(u16, 0x1234), header.id);
    try std.testing.expectEqual(@as(u16, 2), header.qdcount);

    const q1 = try dns.parseQuery(built.packet, allocator);
    defer allocator.free(q1.name);
    try std.testing.expectEqualStrings("example.com", q1.name);
    try std.testing.expectEqual(@as(u16, 1), q1.qtype);
    try std.testing.expectEqual(@as(u16, 1), q1.class);

    var pos: usize = built.second_name_offset;
    const q2_name = try dns.reconstructName(built.packet, &pos, allocator);
    defer allocator.free(q2_name);
    try std.testing.expectEqualStrings("www.example.com", q2_name);
    try std.testing.expect(pos > built.second_name_offset);
}

test "protocol.dns: buildRejectResponse preserves id/question and sets rcode" {
    const allocator = std.testing.allocator;

    const original = try buildQuerySingle(allocator, 0xBEEF, "nxdomain.unit.test", 1);
    defer allocator.free(original);

    const resp = try dns.buildRejectResponse(original, 3, allocator);
    defer allocator.free(resp);

    const hdr = try dns.parseHeader(resp);
    try std.testing.expectEqual(@as(u16, 0xBEEF), hdr.id);
    try std.testing.expectEqual(@as(u1, 1), hdr.qr);
    try std.testing.expectEqual(@as(u4, 3), hdr.rcode);
    try std.testing.expectEqual(@as(u16, 1), hdr.qdcount);
    try std.testing.expectEqual(@as(u16, 0), hdr.ancount);
    try std.testing.expectEqual(@as(u16, 0), hdr.nscount);
    try std.testing.expectEqual(@as(u16, 0), hdr.arcount);

    const qi = try dns.parseQuery(resp, allocator);
    defer allocator.free(qi.name);
    try std.testing.expectEqualStrings("nxdomain.unit.test", qi.name);
    try std.testing.expectEqual(@as(u16, 1), qi.qtype);
    try std.testing.expectEqual(@as(u16, 1), qi.class);
}

test "wire.dns: response validation scans records and UDP truncation preserves question" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0xBEEF, "large.unit.test", 16);
    defer allocator.free(query);

    const response = try allocator.alloc(u8, query.len + 512);
    defer allocator.free(response);
    @memcpy(response[0..query.len], query);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 1, .big);

    const rr = response[query.len..];
    rr[0..2].* = .{ 0xc0, 0x0c };
    std.mem.writeInt(u16, rr[2..4], 16, .big);
    std.mem.writeInt(u16, rr[4..6], 1, .big);
    std.mem.writeInt(u32, rr[6..10], 60, .big);
    std.mem.writeInt(u16, rr[10..12], 500, .big);
    @memset(rr[12..], 0);
    try dns.response_validation.validateResponse(response);

    std.mem.writeInt(u16, rr[2..4], 1, .big);
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(response));
    std.mem.writeInt(u16, rr[2..4], 16, .big);

    var truncated_buf: [512]u8 = undefined;
    const truncated = try dns.truncateResponseForUdp(response, truncated_buf.len, &truncated_buf);
    try std.testing.expectEqual(query.len, truncated.len);
    try std.testing.expect((std.mem.readInt(u16, truncated[2..4], .big) & 0x0200) != 0);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, truncated[6..8], .big));
    try dns.response_validation.validateResponse(truncated);

    std.mem.writeInt(u16, response[6..8], 2, .big);
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(response));
}

test "wire.dns: response validation rejects malformed EDNS" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0xBEF0, "edns.unit.test", 1);
    defer allocator.free(query);

    const Case = struct {
        owner: []const u8,
        rdata: []const u8,
        duplicate: bool = false,
        answer_section: bool = false,
    };
    for ([_]Case{
        .{ .owner = &.{0}, .rdata = &.{ 0, 8, 0, 4, 1 } },
        .{ .owner = &.{ 0xc0, 0x0c }, .rdata = &.{} },
        .{ .owner = &.{0}, .rdata = &.{}, .duplicate = true },
        .{ .owner = &.{0}, .rdata = &.{}, .answer_section = true },
    }) |case| {
        var response: std.ArrayList(u8) = .empty;
        defer response.deinit(allocator);
        try response.appendSlice(allocator, query);
        std.mem.writeInt(u16, response.items[2..4], 0x8180, .big);
        std.mem.writeInt(u16, response.items[6..8], @intFromBool(case.answer_section), .big);
        std.mem.writeInt(u16, response.items[10..12], if (case.answer_section) 0 else if (case.duplicate) 2 else 1, .big);
        try appendOptRecord(&response, allocator, case.owner, case.rdata);
        if (case.duplicate) try appendOptRecord(&response, allocator, &.{0}, &.{});

        try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(response.items));
    }
}

test "wire.dns: response validation checks structured RDATA boundaries" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0xBEF1, "service.unit.test", 1);
    defer allocator.free(query);

    const soa = [_]u8{ 0xc0, 0x0c, 0xc0, 0x0c } ++ (@as([20]u8, @splat(0)));
    const soa_trailing = soa ++ [_]u8{0};
    const srv = (@as([6]u8, @splat(0))) ++ [_]u8{ 0xc0, 0x0c };
    const srv_trailing = srv ++ [_]u8{0};
    const Case = struct { rtype: u16, rdata: []const u8, valid: bool };
    for ([_]Case{
        .{ .rtype = 6, .rdata = &soa, .valid = true },
        .{ .rtype = 6, .rdata = &soa_trailing, .valid = false },
        .{ .rtype = 33, .rdata = &srv, .valid = true },
        .{ .rtype = 33, .rdata = &srv_trailing, .valid = false },
        .{ .rtype = 16, .rdata = &.{0}, .valid = true },
        .{ .rtype = 16, .rdata = &.{}, .valid = false },
    }) |case| {
        var response = std.ArrayList(u8).empty;
        defer response.deinit(allocator);
        try response.appendSlice(allocator, query);
        std.mem.writeInt(u16, response.items[2..4], 0x8180, .big);
        std.mem.writeInt(u16, response.items[6..8], 1, .big);
        try appendAnswerRecord(&response, allocator, case.rtype, case.rdata);

        if (case.valid) {
            try dns.response_validation.validateResponse(response.items);
        } else {
            try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(response.items));
        }
    }
}

test "wire.dns: response validation matches every question" {
    const allocator = std.testing.allocator;
    const built = try buildQueryTwoQuestionsCompressed(allocator);
    defer allocator.free(built.packet);
    const response = try allocator.dupe(u8, built.packet);
    defer allocator.free(response);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);

    try dns.response_validation.validateResponseMatchesQuery(response, built.packet);
    response[3] |= 0x40;
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponseMatchesQuery(response, built.packet));
    response[3] &= ~@as(u8, 0x40);
    response[2] |= 0x08;
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponseMatchesQuery(response, built.packet));
    response[2] &= ~@as(u8, 0x08);
    std.mem.writeInt(u16, response[response.len - 4 ..][0..2], 28, .big);
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponseMatchesQuery(response, built.packet));
}

test "protocol.dns: malformed reserved label type is rejected consistently" {
    const allocator = std.testing.allocator;

    const packet = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x01, 0x00,
        0x01,
    };

    try std.testing.expectError(error.InvalidLabelType, dns.parseQuery(packet[0..], allocator));
    try std.testing.expectError(error.MalformedPacket, dns.buildRejectResponse(packet[0..], 3, allocator));
}

test "protocol.dns: malformed truncated compression pointer is rejected" {
    const allocator = std.testing.allocator;

    const packet = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
    };

    try std.testing.expectError(error.PacketTooShort, dns.parseQuery(packet[0..], allocator));
    try std.testing.expectError(error.MalformedPacket, dns.buildRejectResponse(packet[0..], 3, allocator));

    const out_of_range = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xc0, 0xff, 0x00, 0x01,
        0x00, 0x01,
    };
    try std.testing.expectError(error.InvalidPointer, dns.parseQuery(out_of_range[0..], allocator));
    try std.testing.expectError(error.MalformedPacket, dns.buildRejectResponse(out_of_range[0..], 3, allocator));
}

test "protocol.dns: compression pointer loop is rejected" {
    const allocator = std.testing.allocator;

    const packet = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00, 0x01,
        0x00, 0x01,
    };

    try std.testing.expectError(error.InvalidPointer, dns.parseQuery(packet[0..], allocator));
}

test "protocol.dns: reject response scans all declared questions" {
    const allocator = std.testing.allocator;

    var packet = try buildQuerySingle(allocator, 0xCAFE, "ok.example", 1);
    defer allocator.free(packet);
    std.mem.writeInt(u16, packet[4..6], 2, .big);

    var extended = std.ArrayList(u8).empty;
    defer extended.deinit(allocator);
    try extended.appendSlice(allocator, packet);
    try extended.append(allocator, 0xc0);

    try std.testing.expectError(error.MalformedPacket, dns.buildRejectResponse(extended.items, 3, allocator));
}

test "protocol.dns: overlong qname is rejected by parser and scanner" {
    const allocator = std.testing.allocator;

    var out = std.ArrayList(u8).empty;
    defer out.deinit(allocator);

    var header: [12]u8 = undefined;
    std.mem.writeInt(u16, header[0..2], 0xABCD, .big);
    std.mem.writeInt(u16, header[2..4], 0x0100, .big);
    std.mem.writeInt(u16, header[4..6], 1, .big);
    std.mem.writeInt(u16, header[6..8], 0, .big);
    std.mem.writeInt(u16, header[8..10], 0, .big);
    std.mem.writeInt(u16, header[10..12], 0, .big);
    try out.appendSlice(allocator, header[0..]);

    var label: [63]u8 = @splat('a');
    for ([_]usize{ 63, 63, 63, 62 }) |label_len| {
        try out.append(allocator, @intCast(label_len));
        try out.appendSlice(allocator, label[0..label_len]);
    }
    try out.append(allocator, 0);

    var qtail: [4]u8 = undefined;
    std.mem.writeInt(u16, qtail[0..2], 1, .big);
    std.mem.writeInt(u16, qtail[2..4], 1, .big);
    try out.appendSlice(allocator, qtail[0..]);

    try std.testing.expectError(error.NameTooLong, dns.parseQuery(out.items, allocator));
    try std.testing.expectError(error.MalformedPacket, dns.buildRejectResponse(out.items, 3, allocator));
}

test "wire.dns: response validation rejects invalid compressed owner names" {
    const allocator = std.testing.allocator;
    var response = try buildQuerySingle(allocator, 0xCAFE, "ok.example", 1);
    defer allocator.free(response);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 1, .big);

    const answer_offset = response.len;
    response = try allocator.realloc(response, response.len + 16);
    @memset(response[answer_offset..], 0);
    response[answer_offset] = 0xc0;
    response[answer_offset + 1] = 0xff;
    std.mem.writeInt(u16, response[answer_offset + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u16, response[answer_offset + 4 ..][0..2], 1, .big);
    std.mem.writeInt(u16, response[answer_offset + 10 ..][0..2], 4, .big);
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(response));

    std.mem.writeInt(u16, response[answer_offset..][0..2], @as(u16, 0xc000) | @as(u16, @intCast(answer_offset)), .big);
    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(response));
}

test "wire.dns: response validation keeps domain RDATA inside its record" {
    const allocator = std.testing.allocator;
    const query = try buildQuerySingle(allocator, 0xCAFF, "target.example", 1);
    defer allocator.free(query);

    const response = try allocator.alloc(u8, query.len + 41);
    defer allocator.free(response);
    @memcpy(response[0..query.len], query);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 2, .big);

    var pos = query.len;
    response[pos..][0..2].* = .{ 0xc0, 0x0c };
    std.mem.writeInt(u16, response[pos + 2 ..][0..2], 5, .big);
    std.mem.writeInt(u16, response[pos + 4 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[pos + 6 ..][0..4], 60, .big);
    std.mem.writeInt(u16, response[pos + 10 ..][0..2], 1, .big);
    response[pos + 12] = 0xc0;
    pos += 13;

    response[pos] = 12;
    @memcpy(response[pos + 1 .. pos + 13], "abcdefghijkl");
    response[pos + 13] = 0;
    std.mem.writeInt(u16, response[pos + 14 ..][0..2], 1, .big);
    std.mem.writeInt(u16, response[pos + 16 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[pos + 18 ..][0..4], 60, .big);
    std.mem.writeInt(u16, response[pos + 22 ..][0..2], 4, .big);
    response[pos + 24 ..][0..4].* = .{ 1, 2, 3, 4 };

    try std.testing.expectError(error.InvalidDnsResponse, dns.response_validation.validateResponse(response));

    var rr_pos = query.len;
    const rr = try dns.parseResourceRecord(response, &rr_pos, allocator);
    defer allocator.free(rr.name);
    try std.testing.expectError(error.InvalidRdataLength, dns.extractDomainFromRdata(&rr, response, allocator));
}

test "DNS error builders preserve opcode and RD consistently" {
    const allocator = std.testing.allocator;
    var query = @as([17]u8, @splat(0));
    std.mem.writeInt(u16, query[0..2], 0x1234, .big);
    std.mem.writeInt(u16, query[4..6], 1, .big);
    std.mem.writeInt(u16, query[13..15], 1, .big);
    std.mem.writeInt(u16, query[15..17], 1, .big);
    for ([_]u16{ 0, 0x0100, 0x2800, 0x2900, 0x79f0 }) |flags| {
        std.mem.writeInt(u16, query[2..4], flags, .big);
        const full = try dns.buildRejectResponse(&query, 5, allocator);
        defer allocator.free(full);
        const header = try dns.buildHeaderOnlyResponse(&query, 5, allocator);
        defer allocator.free(header);
        const expected: u16 = 0x8005 | (flags & 0x7900);
        try std.testing.expectEqual(expected, std.mem.readInt(u16, full[2..4], .big));
        try std.testing.expectEqual(expected, std.mem.readInt(u16, header[2..4], .big));
        try std.testing.expectEqualSlices(u8, query[12..], full[12..]);
        try std.testing.expectEqual(@as(usize, 12), header.len);
    }
}

test "DNS header-only errors validate truncated input before allocating" {
    const query = @as([12]u8, @splat(0));
    for (0..query.len) |len| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        try std.testing.expectError(error.PacketTooShort, dns.buildHeaderOnlyResponse(query[0..len], 1, failing.allocator()));
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "UDP truncation requires only the emitted header and question capacity" {
    var response = @as([600]u8, @splat(0));
    std.mem.writeInt(u16, response[0..2], 0x1234, .big);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[4..6], 1, .big);
    std.mem.writeInt(u16, response[6..8], 1, .big);
    std.mem.writeInt(u16, response[13..15], 1, .big);
    std.mem.writeInt(u16, response[15..17], 1, .big);
    var output: [17]u8 = undefined;
    const truncated = try dns.truncateResponseForUdp(&response, 512, &output);
    try std.testing.expectEqual(@as(usize, 17), truncated.len);
    try std.testing.expectEqual(@as(u16, 0x8380), std.mem.readInt(u16, truncated[2..4], .big));
    try std.testing.expectEqualSlices(u8, response[12..17], truncated[12..]);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, truncated[4..6], .big));
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, truncated[6..8], .big));

    const header = try dns.truncateResponseForUdp(&response, 15, output[0..12]);
    try std.testing.expectEqual(@as(usize, 12), header.len);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, header[4..6], .big));
    try std.testing.expectError(error.InvalidDnsResponse, dns.truncateResponseForUdp(&response, 512, output[0..16]));
    try std.testing.expectError(error.InvalidDnsResponse, dns.truncateResponseForUdp(&response, 11, &output));
    const unchanged = try dns.truncateResponseForUdp(&response, response.len, output[0..0]);
    try std.testing.expectEqual(response[0..].ptr, unchanged.ptr);
}

test "DNS presentation names preserve aliases and unknown wire values" {
    const Type = dns.rr_types.QueryType;
    const Code = dns.rcode.ResponseCode;
    const Record = dns.response_record.ResponseRecordType;
    for (std.enums.values(Type)) |t| try std.testing.expectEqual(t, Type.fromString(t.toString()).?);
    for (std.enums.values(Code)) |c| try std.testing.expectEqual(c, Code.fromString(c.toString()).?);
    for (std.enums.values(Record)) |r| try std.testing.expectEqual(r, Record.fromUpperString(@tagName(r)).?);
    try std.testing.expectEqual(Type.ANY, Type.fromString(" * ").?);
    try std.testing.expectEqual(Type.NSAP_PTR, Type.fromString("nsap_ptr").?);
    try std.testing.expectEqualStrings("NSAP-PTR", Type.NSAP_PTR.toString());
    try std.testing.expectEqualStrings("UNKNOWN", Type.fromString("type65535").?.toString());
    try std.testing.expectEqualStrings("UNKNOWN", Code.fromU8(15).?.toString());
    try std.testing.expect(Type.fromString("TYPE65536") == null);
    try std.testing.expect(Record.fromUpperString("aaaa") == null);
    try std.testing.expectEqual(Record.AAAA, Record.fromString("aAaA").?);
}

test "DNS BADVERS preserves only complete questions and emits a version zero OPT" {
    const allocator = std.testing.allocator;
    const query = [_]u8{ 0x12, 0x34, 0x29, 0xff, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'A', 0, 0, 1, 0, 1 };
    const opt = [_]u8{ 0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0 };
    for ([_]usize{ 12, query.len - 1, query.len }) |len| {
        const response = try dns.buildBadVersResponse(query[0..len], allocator);
        defer allocator.free(response);
        const complete = len == query.len;
        const end: usize = if (complete) query.len else 12;
        try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0xa9, 0, 0, @intFromBool(complete), 0, 0, 0, 0, 0, 1 }, response[0..12]);
        try std.testing.expectEqualSlices(u8, query[12..end], response[12..end]);
        try std.testing.expectEqualSlices(u8, &opt, response[end..]);
    }
}

test "DNS hosts and explicit replies use the same flags and question" {
    const allocator = std.testing.allocator;
    const query = [_]u8{ 0x12, 0x34, 0x2b, 0xff, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'A', 0, 0, 1, 0, 1 };
    const flags = dns.ReplyFlags{ .aa = true, .ra = true, .ad = true, .cd = true };
    const hosts = try dns.buildHostsResponseWithOptions(&query, &.{"192.0.2.1"}, 1, flags, 30, allocator);
    defer allocator.free(hosts);
    const reply = try dns.buildReplyResponse(&query, 0, flags, &.{
        .{ .name = "", .rtype = .A, .ttl = 30, .rdata = .{ .A = .{ 192, 0, 2, 1 } } },
    }, &.{}, &.{}, allocator);
    defer allocator.free(reply);
    try std.testing.expectEqualSlices(u8, hosts, reply);
    try std.testing.expectEqual(@as(u16, 0xadb0), std.mem.readInt(u16, reply[2..4], .big));
    try std.testing.expectEqualSlices(u8, query[12..], reply[12..query.len]);
}
