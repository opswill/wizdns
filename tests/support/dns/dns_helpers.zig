// Builds DNS queries and single-answer responses for tests.

const std = @import("std");
const dns = @import("wizdns").wire.dns;

pub fn buildDnsQuery(allocator: std.mem.Allocator, id: u16, qname: []const u8, qtype: u16) ![]u8 {
    const packet = try dns.address_query.buildQueryPacket(allocator, qname, qtype);
    dns.transaction_id.writeAssumeCapacity(packet, id);
    return packet;
}

pub fn buildAResponse(allocator: std.mem.Allocator, query: []const u8, ttl: u32) ![]u8 {
    const question_end = try dns.wire_scan.questionSectionEnd(query, 1);
    var response = try allocator.alloc(u8, question_end + 16);
    @memcpy(response[0..question_end], query[0..question_end]);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 1, .big);
    std.mem.writeInt(u16, response[8..10], 0, .big);
    std.mem.writeInt(u16, response[10..12], 0, .big);
    response[question_end] = 0xc0;
    response[question_end + 1] = 0x0c;
    std.mem.writeInt(u16, response[question_end + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u16, response[question_end + 4 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[question_end + 6 ..][0..4], ttl, .big);
    std.mem.writeInt(u16, response[question_end + 10 ..][0..2], 4, .big);
    response[question_end + 12 ..][0..4].* = .{ 1, 2, 3, 4 };
    return response;
}
