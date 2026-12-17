// Test support for dns packet asserts.

const std = @import("std");
const wizdns = @import("wizdns");

pub const dns = wizdns.wire.dns;

pub const AnswerInfo = struct {
    rtype: u16,
    ttl: u32,
    ip: []u8,

    pub fn deinit(self: *AnswerInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.ip);
    }
};

pub fn expectSingleAAnswer(packet: []const u8, expected_qname: []const u8, expected_ip: []const u8, expected_ttl: u32) !void {
    const allocator = std.testing.allocator;
    const effective_rcode = try dns.response_validation.validateResponseRcode(packet);
    const header = try dns.parseHeader(packet);
    try std.testing.expectEqual(@as(u16, 0), effective_rcode);
    try std.testing.expectEqual(@as(u16, 1), header.qdcount);
    try std.testing.expectEqual(@as(u16, 1), header.ancount);

    const question = try dns.parseQuery(packet, allocator);
    defer allocator.free(question.name);
    try std.testing.expectEqualStrings(expected_qname, question.name);
    try std.testing.expectEqual(@as(u16, 1), question.qtype);
    try std.testing.expectEqual(@as(u16, 1), question.class);

    var pos: usize = dns.framing.HEADER_BYTES;
    _ = try dns.wire_scan.scanQuestion(packet, &pos);

    const rr = try dns.parseResourceRecord(packet, &pos, allocator);
    defer allocator.free(rr.name);
    try std.testing.expectEqualStrings(expected_qname, rr.name);
    try std.testing.expectEqual(@as(u16, 1), rr.rtype);
    try std.testing.expectEqual(@as(u16, 1), rr.class);
    try std.testing.expectEqual(expected_ttl, rr.ttl);

    const ip = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip);
    try std.testing.expectEqualStrings(expected_ip, ip);
}

pub fn extractSingleAnswerIp(packet: []const u8, allocator: std.mem.Allocator) ![]u8 {
    return (try extractSingleAnswerInfo(packet, allocator)).ip;
}

pub fn extractSingleAnswerInfo(packet: []const u8, allocator: std.mem.Allocator) !AnswerInfo {
    try dns.response_validation.validateResponse(packet);
    const header = try dns.parseHeader(packet);
    if (header.qdcount != 1 or header.ancount != 1) return error.TestUnexpectedResult;

    var pos: usize = dns.framing.HEADER_BYTES;
    _ = try dns.wire_scan.scanQuestion(packet, &pos);

    const rr = try dns.parseResourceRecord(packet, &pos, allocator);
    defer allocator.free(rr.name);
    if (rr.class != 1) return error.TestUnexpectedResult;
    return .{
        .rtype = rr.rtype,
        .ttl = rr.ttl,
        .ip = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse return error.TestUnexpectedResult,
    };
}

pub fn expectTxtAnswers(packet: []const u8, request: []const u8, count: u16, ttl: u32, expected_text: []const u8) !void {
    const allocator = std.testing.allocator;
    const validation = dns.response_validation;
    const rcode = try validation.validateResponseMatchesExpectation(packet, try validation.queryExpectation(request));
    try std.testing.expectEqual(@as(u16, 0), rcode);
    try std.testing.expectEqual(count, (try dns.parseHeader(packet)).ancount);
    const question = try dns.parseQuery(request, allocator);
    defer allocator.free(question.name);
    var pos: usize = dns.framing.HEADER_BYTES;
    _ = try dns.wire_scan.scanQuestion(packet, &pos);
    for (0..count) |_| {
        const rr = try dns.parseResourceRecord(packet, &pos, allocator);
        defer allocator.free(rr.name);
        try std.testing.expect(std.ascii.eqlIgnoreCase(question.name, rr.name));
        try std.testing.expectEqual(@as(u16, 16), rr.rtype);
        try std.testing.expectEqual(@as(u16, 1), rr.class);
        try std.testing.expectEqual(ttl, rr.ttl);
        const text = (try dns.extractTextFromRdata(&rr, allocator)) orelse return error.MissingText;
        defer allocator.free(text);
        try std.testing.expectEqualStrings(expected_text, text);
    }
}
